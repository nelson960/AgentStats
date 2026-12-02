# Homebrew Cask for `nelson960/homebrew-tap` (`Casks/agentstats.rb`).
# Before publishing to your tap repo:
#   Replace `<REPLACE_WITH_SHA256_FROM_RELEASE>` with the exact SHA-256 of `AgentStats-v0.1.0-universal.dmg`
#   from the v0.1.0 GitHub Release `.sha256` asset.

cask "agentstats" do
  version "0.1.0"
  sha256 "<REPLACE_WITH_SHA256_FROM_RELEASE>"

  url "https://github.com/nelson960/AgentStats/releases/download/v#{version}/AgentStats-v#{version}-universal.dmg"
  name "AgentStats"
  desc "Native macOS menu bar monitor for AI coding agents"
  homepage "https://github.com/nelson960/AgentStats"

  depends_on macos: ">= :sonoma"

  app "AgentStats.app"

  uninstall quit: "com.agentstats.app"

  zap trash: [
    "~/Library/Application Support/AgentStats",
    "~/Library/Preferences/com.agentstats.app.plist",
  ]

  caveats <<~EOS
    If you enabled agent hooks in AgentStats Settings, click "Disable" for each
    agent before uninstalling, or remove the "event-forwarder" entries from:
      ~/.claude/settings.json
      ~/.codex/hooks.json
      ~/.gemini/config/hooks.json

    Note: If the release build is ad-hoc signed (not notarized by Apple) and
    macOS blocks the first launch, verify the download source and open via:
      System Settings -> Privacy & Security -> Open Anyway
  EOS
end
