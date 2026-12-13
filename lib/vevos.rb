require "base64"
require "digest"
require "ipaddr"
require "json"
require "net/http"
require "openssl"
require "securerandom"
require "uri"
require "jwt"
require "oauth2"

module Vevos
  class Error < StandardError; end

  module MLDSA87
    extend JWT::JWA::SigningAlgorithm

    def self.alg
      "ML-DSA-87"
    end

    def self.verify(data:, signature:, verification_key:)
      verification_key.verify(nil, signature, data)
    end
  end

  class Client
    def initialize(issuer:, client_id:, redirect_uri:, client_secret: nil, signing_algorithm: "RS256")
      raise Error, "client_id is required" unless client_id.is_a?(String) && !client_id.empty?
      raise Error, "client_secret must be a string" unless client_secret.nil? || client_secret.is_a?(String)
      raise Error, "unsupported signing algorithm" unless ["RS256", "ML-DSA-87"].include?(signing_algorithm)

      @issuer = validate_url(issuer, issuer: true)
      @redirect_uri = validate_url(redirect_uri)
      @client_id = client_id
      @client_secret = client_secret&.empty? ? nil : client_secret
      @signing_algorithm = signing_algorithm
      @metadata = json_get("#{@issuer}/.well-known/openid-configuration")
      raise Error, "OIDC issuer mismatch" unless @metadata["issuer"] == @issuer

      %w[authorization_endpoint token_endpoint jwks_uri].each { |key| validate_url(@metadata[key]) }
      validate_url(@metadata["end_session_endpoint"]) if @metadata.key?("end_session_endpoint")
      @oauth = OAuth2::Client.new(
        @client_id, @client_secret,
        site: @issuer,
        authorize_url: @metadata["authorization_endpoint"],
        token_url: @metadata["token_endpoint"],
        auth_scheme: :request_body,
        max_redirects: 0,
        connection_opts: { request: { open_timeout: 10, timeout: 10 } }
      )
    end

    def start
      transaction = {
        "state" => SecureRandom.urlsafe_base64(32, false),
        "nonce" => SecureRandom.urlsafe_base64(32, false),
        "verifier" => SecureRandom.urlsafe_base64(32, false)
      }
      challenge = Base64.urlsafe_encode64(Digest::SHA256.digest(transaction["verifier"]), padding: false)
      url = @oauth.auth_code.authorize_url(
        redirect_uri: @redirect_uri, scope: "openid email profile",
        state: transaction["state"], nonce: transaction["nonce"],
        code_challenge: challenge, code_challenge_method: "S256"
      )
      [url, transaction]
    end

    def complete(callback_url, transaction)
      unless transaction.is_a?(Hash) && %w[state nonce verifier].all? { |key| transaction[key].is_a?(String) && !transaction[key].empty? }
        raise Error, "invalid login transaction"
      end
      uri = URI.parse(callback_url)
      raise Error, "unexpected callback fragment" if uri.fragment
      params = URI.decode_www_form(uri.query.to_s).group_by(&:first).transform_values { |pairs| pairs.map(&:last) }
      raise Error, "duplicate callback parameter" if %w[state code error iss].any? { |key| params.fetch(key, []).length > 1 }
      raise Error, "unexpected authorization response" if %w[id_token access_token token_type response].any? { |key| params.key?(key) }

      actual_state = params.fetch("state", [""]).first
      expected_state = transaction["state"]
      unless actual_state.bytesize == expected_state.bytesize && OpenSSL.fixed_length_secure_compare(actual_state, expected_state)
        raise Error, "invalid state"
      end
      response_issuer = params.fetch("iss", [nil]).first
      if (response_issuer && response_issuer != @issuer) ||
         (@metadata["authorization_response_iss_parameter_supported"] && !response_issuer)
        raise Error, "invalid authorization response issuer"
      end
      raise Error, "authorization was rejected" if params.key?("error")
      code = params.fetch("code", [""]).first
      raise Error, "missing authorization code" if code.empty?

      token = @oauth.auth_code.get_token(code, redirect_uri: @redirect_uri, code_verifier: transaction["verifier"])
      raise Error, "unexpected token endpoint HTTP status" unless token.response.status == 200
      tokens = token.to_hash.transform_keys(&:to_s)
      access = tokens["access_token"]
      id_token = tokens["id_token"]
      unless access.is_a?(String) && !access.empty? && id_token.is_a?(String) &&
             tokens["token_type"].is_a?(String) && tokens["token_type"].downcase == "bearer"
        raise Error, "invalid token response"
      end
      [tokens, verify(id_token, access, transaction["nonce"])]
    end

    def logout_url(post_logout_redirect_uri)
      endpoint = @metadata["end_session_endpoint"]
      raise Error, "provider does not advertise an end-session endpoint" unless endpoint

      uri = URI.parse(endpoint)
      query = URI.decode_www_form(uri.query.to_s)
      query.concat([["client_id", @client_id], ["post_logout_redirect_uri", validate_url(post_logout_redirect_uri)]])
      uri.query = URI.encode_www_form(query)
      uri.to_s
    end

    private

    def validate_url(value, issuer: false)
      uri = URI.parse(value)
      hostname = uri.hostname
      loopback = hostname == "localhost"
      begin
        loopback ||= IPAddr.new(hostname).loopback? if hostname
      rescue IPAddr::InvalidAddressError
        # Hostnames other than localhost require HTTPS.
      end
      if !hostname || uri.userinfo || uri.fragment ||
         (uri.scheme != "https" && !(uri.scheme == "http" && loopback)) ||
         (issuer && (uri.query || value.end_with?("/")))
        raise Error, "invalid or insecure URL"
      end
      value
    rescue URI::InvalidURIError, TypeError
      raise Error, "invalid or insecure URL"
    end

    def json_get(url)
      uri = URI.parse(url)
      http = Net::HTTP.new(uri.hostname, uri.port, nil)
      http.use_ssl = uri.scheme == "https"
      http.open_timeout = 10
      http.read_timeout = 10
      body = +""
      http.start do |connection|
        connection.request(Net::HTTP::Get.new(uri.request_uri)) do |response|
          raise Error, "unexpected HTTP status #{response.code}" unless response.code == "200"
          response.read_body do |part|
            body << part
            raise Error, "OIDC response exceeds size limit" if body.bytesize > 1024 * 1024
          end
        end
      end
      result = JSON.parse(body)
      raise Error, "OIDC response must be a JSON object" unless result.is_a?(Hash)
      result
    end

    def verify(token, access_token, nonce)
      header = JWT.decode(token, nil, false).last
      unless header["alg"] == @signing_algorithm && header["kid"].is_a?(String) &&
             !header["kid"].empty? && !header.key?("crit") && !header.key?("b64")
        raise Error, "invalid ID token header"
      end
      keys = json_get(@metadata["jwks_uri"])["keys"]
      raise Error, "invalid JWKS" unless keys.is_a?(Array)
      type = @signing_algorithm == "RS256" ? "RSA" : "AKP"
      matches = keys.select do |key|
        key.is_a?(Hash) && key["kid"] == header["kid"] && key["kty"] == type &&
          key.fetch("alg", @signing_algorithm) == @signing_algorithm &&
          key.fetch("use", "sig") == "sig" &&
          (!key.key?("key_ops") || (key["key_ops"].is_a?(Array) && key["key_ops"].include?("verify")))
      end
      raise Error, "missing or ambiguous signing key" unless matches.length == 1
      jwk = matches.first
      if @signing_algorithm == "RS256"
        public_key = JWT::JWK.import(jwk).public_key
        raise Error, "RSA signing key is too short" if public_key.n.num_bits < 2048
        algorithm = "RS256"
      else
        raise Error, "invalid ML-DSA-87 key" unless jwk["alg"] == "ML-DSA-87" && jwk["pub"].is_a?(String)
        raw = Base64.urlsafe_decode64(jwk["pub"])
        raise Error, "invalid ML-DSA-87 key" unless raw.bytesize == 2592
        algorithm_id = OpenSSL::ASN1::Sequence([OpenSSL::ASN1::ObjectId("2.16.840.1.101.3.4.3.19")])
        public_key = OpenSSL::PKey.read(OpenSSL::ASN1::Sequence([algorithm_id, OpenSSL::ASN1::BitString(raw)]).to_der)
        algorithm = MLDSA87
      end
      claims, = JWT.decode(
        token, public_key, true, algorithm: algorithm, iss: @issuer, verify_iss: true,
        aud: @client_id, verify_aud: true, verify_iat: true,
        required_claims: %w[iss sub aud exp iat nonce]
      )
      unless claims["sub"].is_a?(String) && !claims["sub"].empty? &&
             claims["nonce"].is_a?(String) && claims["nonce"].bytesize == nonce.bytesize &&
             OpenSSL.fixed_length_secure_compare(claims["nonce"], nonce) &&
             claims["exp"].is_a?(Numeric) && claims["iat"].is_a?(Numeric)
        raise Error, "invalid ID token claims"
      end
      audience = claims["aud"]
      if audience.is_a?(Array) && (audience.empty? || audience.any? { |item| !item.is_a?(String) })
        raise Error, "invalid audience"
      end
      if (claims.key?("azp") && claims["azp"] != @client_id) ||
         (audience.is_a?(Array) && audience.length > 1 && claims["azp"] != @client_id)
        raise Error, "invalid authorized party"
      end
      if claims.key?("at_hash")
        raise Error, "ML-DSA-87 at_hash is not supported" unless @signing_algorithm == "RS256"
        expected = Base64.urlsafe_encode64(Digest::SHA256.digest(access_token)[0, 16], padding: false)
        actual = claims["at_hash"]
        unless actual.is_a?(String) && actual.bytesize == expected.bytesize && OpenSSL.fixed_length_secure_compare(actual, expected)
          raise Error, "invalid access token hash"
        end
      end
      claims
    end
  end
end
