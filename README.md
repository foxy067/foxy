# FOXY BOT loader (067 / peace channel) v2.3.3

Requires Node.js >= 22. On Altare, select the Node 22 runtime image
(`ghcr.io/pelican-eggs/yolks:nodejs_22`) before starting; Node 20 breaks
native dependencies.

1. Upload the loader files.
2. Open `.env` and paste your session after `SESSION_ID=`
   (starts with `FOXY-BOT:` or `WOLF-BOT:`), or leave it blank and use
   the pairing menu on first start.
3. Start the app. Runtime files (`.env`, `session/`, `data/`,
   `downloads/`, `logs/foxy-bot.log`, settings) stay visible at the
   panel root; bot code stays nested/sealed. Updates never overwrite a
   filled `.env`.
