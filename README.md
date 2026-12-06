# Furnova Sprint 1 — User Management

This project keeps the original furniture-themed HTML interface and adds a real Node.js backend, SQLite database, email OTP verification, login, password reset, and admin approval.

## Requirements
- Node.js 20 or newer
- npm
- SMTP email account (optional for browsing, required for registration OTP and password reset)

## Run locally
1. Extract this ZIP.
2. Open the extracted folder in VS Code.
3. Open a terminal in this folder and run:

   ```bash
   npm install
   ```

4. Copy `.env.example` to a new file named `.env`.
5. Edit `.env`:
   - Set a long random `JWT_SECRET` (at least 32 characters).
   - Configure SMTP email settings.
   - Change `ADMIN_EMAIL` and `ADMIN_PASSWORD`.
6. Start the app:

   ```bash
   npm start
   ```

7. Open **http://localhost:3000** in your browser.

## How real email OTP works
- User submits the registration form.
- The backend generates a random 6-digit OTP and emails it to the entered email address.
- OTP expires after 5 minutes and allows up to 5 attempts.
- The account is created only after successful verification.
- Password reset uses a separate email OTP.

### Gmail setup
For Gmail SMTP, enable 2-Step Verification on the Google account, then create an **App Password** in Google Account security settings. Put that App Password in `EMAIL_PASS`. Do not use your normal Gmail password. Google may not offer App Passwords for every account or account policy.

Never share `.env`, SMTP passwords, App Passwords, or `JWT_SECRET` publicly or commit them to GitHub.

## Where registration data is stored
- All verified accounts are stored in the SQLite database file `furnova.db` in the project folder.
- Log in using the admin credentials from `.env` to see registered users and approve Seller/Delivery Agent accounts.
- You can also open `furnova.db` with the free **DB Browser for SQLite** application.
- The database is local to the computer running this server. For a team-wide deployed website, host the server and database on a shared server.

## Admin login
Use the `ADMIN_EMAIL` and `ADMIN_PASSWORD` values from `.env`. The sample values in `.env.example` are placeholders and should be changed.

## Included Sprint 1 scope
- Customer, Seller, and Delivery Agent registration
- Email OTP verification
- Login with email or phone
- Password reset by email OTP
- Admin login
- Seller and Delivery Agent approval
- SQLite user database

## Notes / limitations
- This is an academic prototype, not a production deployment.
- The server must be running for the website/API to work.
- Real OTP email requires valid SMTP configuration and internet access.
- No actual SMS OTP, payments, furniture listings, or delivery workflow are included; this package is only Sprint 1 user management.
- Keep `.env` private. The `.env.example` file contains placeholders only.
