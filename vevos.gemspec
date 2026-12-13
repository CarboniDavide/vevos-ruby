Gem::Specification.new do |spec|
  spec.name = "vevos"
  spec.version = "0.0.0"
  spec.summary = "Server-side OpenID Connect client for Vevos"
  spec.authors = ["Davide Carboni"]
  spec.license = "MIT"
  spec.homepage = "https://github.com/CarboniDavide/vevos-ruby"
  spec.metadata["source_code_uri"] = "https://github.com/CarboniDavide/vevos-ruby"
  spec.required_ruby_version = ">= 3.2"
  spec.files = Dir["lib/**/*.rb", "README.md", "LICENSE"]
  spec.require_paths = ["lib"]
  spec.add_dependency "oauth2", ">= 2.1", "< 3"
  spec.add_dependency "jwt", ">= 3.0", "< 4"
end
