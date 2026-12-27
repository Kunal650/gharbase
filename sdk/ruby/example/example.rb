# GharBase Ruby SDK ka chhota example.
# Chalao (apna GharBase server pehle chalao, phir):
#   ruby -I../lib example.rb
# Email/password environment se aate hain -- asli password code
# mein kabhi mat likho.

require "gharbase"

gb = GharBase::Client.new(ENV.fetch("GHARBASE_URL", "http://127.0.0.1:8765"))

begin
  gb.login(ENV.fetch("GHARBASE_EMAIL"), ENV.fetch("GHARBASE_PASSWORD"))
rescue GharBase::MfaRequiredError => e
  print "Authenticator code dalo: "
  gb.complete_mfa_login(e.challenge_token, $stdin.gets.to_s.strip)
end

# Hindi khoj: "kitab" se पुस्तक wali rows bhi milengi.
page = gb.search_hi("kitabein", "title", "kitab", limit: 10)
page["rows"].each do |row|
  puts "#{row['id']}: #{row['title']}"
end
