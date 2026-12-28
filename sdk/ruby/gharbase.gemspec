# Local gemspec only -- nothing has been published to RubyGems.
# Zero runtime dependencies: Ruby standard library hi kaafi hai.

require_relative "lib/gharbase/client"

Gem::Specification.new do |spec|
  spec.name = "gharbase"
  spec.version = GharBase::VERSION
  spec.summary = "GharBase Ruby SDK -- Ek laptop, pura cloud"
  spec.description =
    "Standard-library-only Ruby client for a self-hosted GharBase " \
    "server: cookie+CSRF auth with MFA, tables, Hindi search_hi, " \
    "files, CSV, webhooks and SSE realtime."
  spec.authors = ["Kunal650"]
  spec.license = "MIT"
  spec.required_ruby_version = ">= 3.0"
  spec.files = Dir["lib/**/*.rb", "README.md"]
  spec.require_paths = ["lib"]
  # Koi dependency ghoshit nahi hai -- jaan-bujhkar.
end
