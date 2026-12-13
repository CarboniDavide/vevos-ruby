require "minitest/autorun"
require "socket"
require "time"
require "vevos"

class IssuerServer
  attr_accessor :algorithm, :nonce, :form, :exchanges, :require_issuer
  attr_reader :issuer

  def initialize
    @server = TCPServer.new("127.0.0.1", 0)
    @issuer = "http://127.0.0.1:#{@server.addr[1]}"
    @rsa = OpenSSL::PKey::RSA.generate(2048)
    @pq = OpenSSL::PKey.generate_key("ML-DSA-87")
    @thread = Thread.new do
      loop do
        begin
          connection = @server.accept
        rescue IOError, Errno::EBADF
          break
        end
        handle(connection)
      end
    end
  end

  def close
    @server.close
    @thread.join
  end

  def b64(data)
    Base64.urlsafe_encode64(data, padding: false)
  end

  def handle(connection)
    request = connection.gets
    return unless request
    method, path, = request.split
    status = 200
    headers = {}
    while (line = connection.gets) && line != "\r\n"
      key, value = line.split(":", 2)
      headers[key.downcase] = value.strip
    end
    data = case [method, path]
           when ["GET", "/.well-known/openid-configuration"]
             {
               issuer: @issuer, authorization_endpoint: "#{@issuer}/authorize",
               token_endpoint: "#{@issuer}/token", jwks_uri: "#{@issuer}/jwks",
               end_session_endpoint: "#{@issuer}/logout",
               authorization_response_iss_parameter_supported: !!@require_issuer
             }
           when ["GET", "/jwks"]
             rsa = JWT::JWK.new(@rsa.public_key, kid: "rsa", alg: "RS256", use: "sig").export
             public_der = OpenSSL::ASN1.decode(@pq.public_to_der)
             pq = { kty: "AKP", kid: "pq", alg: "ML-DSA-87", pub: b64(public_der.value[1].value), use: "sig" }
             { keys: [rsa, pq] }
           when ["POST", "/token"]
             @form = URI.decode_www_form(connection.read(headers.fetch("content-length").to_i)).to_h
             @exchanges = (@exchanges || 0) + 1
             code = @form["code"]
             status = 302 if code == "redirect"
             claims = { iss: @issuer, aud: "app", sub: "user", nonce: @nonce, iat: Time.now.to_i, exp: Time.now.to_i + 60 }
             claims[:iss] = "https://other.invalid" if code == "bad-issuer"
             claims[:aud] = "other" if code == "bad-audience"
             claims[:nonce] = "wrong" if code == "bad-nonce"
             claims[:exp] = Time.now.to_i - 60 if code == "expired"
             claims.delete(:iat) if code == "missing-iat"
             claims.merge!(aud: ["app", "other"], azp: "other") if code == "bad-azp"
             claims[:at_hash] = "invalid" if code == "at-hash"
             claims[:at_hash] = b64(Digest::SHA256.digest("access")[0, 16]) if code == "valid-at-hash"
             algorithm = @algorithm
             algorithm = algorithm == "RS256" ? "ML-DSA-87" : "RS256" if code == "wrong-algorithm"
             header = { kid: algorithm == "RS256" ? "rsa" : "pq" }
             header[:kid] = "unknown" if code == "unknown-kid"
             header.merge!(crit: ["unknown"], unknown: true) if code == "critical"
             token = if algorithm == "RS256"
                       JWT.encode(claims, @rsa, "RS256", header)
                     else
                       input = [b64(JSON.generate(header.merge(alg: "ML-DSA-87"))), b64(JSON.generate(claims))].join(".")
                       [input, b64(@pq.sign(nil, input))].join(".")
                     end
             if code == "bad-signature"
               parts = token.split(".")
               parts[2][0] = parts[2][0] == "A" ? "B" : "A"
               token = parts.join(".")
             end
             { access_token: "access", token_type: "Bearer", id_token: token }
           else
             raise "unexpected request #{method} #{path}"
           end
    body = JSON.generate(data)
    connection.write("HTTP/1.1 #{status} #{status == 200 ? 'OK' : 'Found'}\r\nLocation: /redirect-target\r\nContent-Type: application/json\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}")
  ensure
    connection.close
  end
end

class ClientTest < Minitest::Test
  def setup
    @server = IssuerServer.new
  end

  def teardown
    @server.close
  end

  def test_login_and_rejections
    ["RS256", "ML-DSA-87"].each do |algorithm|
      [nil, "secret"].each do |secret|
        @server.algorithm = algorithm
        client = Vevos::Client.new(
          issuer: @server.issuer, client_id: "app", client_secret: secret,
          redirect_uri: "#{@server.issuer}/callback", signing_algorithm: algorithm
        )
        url, transaction = client.start
        @server.nonce = transaction["nonce"]
        params = URI.decode_www_form(URI.parse(url).query).to_h
        assert_equal "S256", params["code_challenge_method"]
        expected = Base64.urlsafe_encode64(Digest::SHA256.digest(transaction["verifier"]), padding: false)
        assert_equal expected, params["code_challenge"]
        callback = ->(code, state = transaction["state"]) { "#{@server.issuer}/callback?state=#{state}&code=#{code}" }
        tokens, claims = client.complete(callback.call("good"), transaction)
        assert_equal "user", claims["sub"]
        assert_equal "access", tokens["access_token"]
        assert_equal transaction["verifier"], @server.form["code_verifier"]
        assert_equal secret, @server.form["client_secret"] if secret
        refute @server.form.key?("client_secret") unless secret
        assert_equal "user", client.complete(callback.call("valid-at-hash"), transaction)[1]["sub"] if algorithm == "RS256"
        %w[bad-issuer bad-audience bad-nonce expired missing-iat bad-azp bad-signature at-hash unknown-kid critical redirect wrong-algorithm].each do |code|
          assert_raises(Vevos::Error, JWT::DecodeError, OpenSSL::PKey::PKeyError, "#{algorithm}: #{code}") do
            client.complete(callback.call(code), transaction)
          end
        end
        exchanges = @server.exchanges
        assert_raises(Vevos::Error) { client.complete(callback.call("good", "wrong"), transaction) }
        assert_raises(Vevos::Error) { client.complete(callback.call("good") + "&code=second", transaction) }
        assert_raises(Vevos::Error) { client.complete(callback.call("good") + "&iss=https%3A%2F%2Fother.invalid", transaction) }
        assert_equal exchanges, @server.exchanges
        assert_includes client.logout_url("#{@server.issuer}/signed-out"), "client_id=app"
      end
    end
  end

  def test_rejects_insecure_issuer
    assert_raises(Vevos::Error) do
      Vevos::Client.new(issuer: "http://example.com", client_id: "app", redirect_uri: "http://localhost/cb")
    end
  end

  def test_required_authorization_response_issuer
    @server.require_issuer = true
    @server.algorithm = "RS256"
    client = Vevos::Client.new(issuer: @server.issuer, client_id: "app", redirect_uri: "#{@server.issuer}/callback")
    _, transaction = client.start
    @server.nonce = transaction["nonce"]
    query = { state: transaction["state"], code: "good" }
    assert_raises(Vevos::Error) { client.complete("/callback?#{URI.encode_www_form(query)}", transaction) }
    query[:iss] = @server.issuer
    assert_equal "user", client.complete("/callback?#{URI.encode_www_form(query)}", transaction)[1]["sub"]
  end
end
