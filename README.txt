Run: install Node.js 18+, then in this folder:
  First: node setup.js  (add the key it prints to Google or Microsoft Authenticator)
  Then start with ADMIN_PASSWORD and ADMIN_TOTP_SECRET both set:
  Mac/Linux:          ADMIN_PASSWORD="your-long-password" node server.js   (with ADMIN_TOTP_SECRET="key" in front)
  Windows PowerShell: $env:ADMIN_PASSWORD="your-long-password"; $env:ADMIN_TOTP_SECRET="key"; node server.js
Site: http://localhost:3000   Admin: /admin (also /backend and /manage)

Online: use a host that runs Node.js with a persistent disk, set ADMIN_PASSWORD there and use HTTPS.
Back up the data folder: it holds your added projects and images.
