# Basic Web Security Platform with MFA

A secure authentication system implementing password hashing and Multi-Factor Authentication (MFA) using Python Flask.

## Project Team - GMIT Polytechnic
- Aditya B.M (569CS23001)
- Lavakumara.N (569CS23020)
- Jeevan P.S (569CS23014)
- Austin.A (569CS23007)
- Varun.R.Y (569CS23053)
- Preetham.N.D (569CS23026)

**Guided by:** Mr. SANDEEP C N

## Features

✅ Secure user registration and login  
✅ Password hashing using bcrypt  
✅ Time-based One-Time Password (TOTP) MFA  
✅ QR code generation for authenticator apps  
✅ Secure session management  
✅ Login activity logging  
✅ Responsive web interface  

## Technologies Used

- **Backend:** Python 3.x, Flask
- **Database:** SQLite
- **Security:** Werkzeug (password hashing), PyOTP (MFA)
- **Frontend:** HTML5, CSS3, JavaScript

## Installation

1. **Install dependencies:**
```bash
pip install -r requirements.txt
```

2. **Run the application:**
```bash
python app.py
```

3. **Access the application:**
Open your browser and navigate to: `http://localhost:5000`

## Usage

### Registration
1. Navigate to the registration page
2. Enter username, email, and password (minimum 8 characters)
3. Click "Register"

### Login with MFA
1. Enter your username and password
2. Scan the QR code with an authenticator app (Google Authenticator, Authy, etc.)
3. Enter the 6-digit OTP code from your authenticator
4. Access your secure dashboard

## Project Structure

```
MFA/
├── app.py                  # Main Flask application
├── requirements.txt        # Python dependencies
├── users.db               # SQLite database (auto-created)
├── templates/
│   ├── base.html          # Base template
│   ├── login.html         # Login page
│   ├── register.html      # Registration page
│   ├── verify_mfa.html    # MFA verification page
│   └── dashboard.html     # User dashboard
└── static/
    └── css/
        └── style.css      # Styling
```

## Security Features

1. **Password Hashing:** Passwords are hashed using Werkzeug's security functions (bcrypt)
2. **MFA Protection:** Time-based OTP adds an extra layer of security
3. **Session Management:** Secure session cookies with timeout
4. **Login Logging:** All login attempts are logged with timestamps and IP addresses
5. **Input Validation:** Server-side validation for all user inputs

## Database Schema

### Users Table
- id (PRIMARY KEY)
- username (UNIQUE)
- email (UNIQUE)
- password (hashed)
- otp_secret
- created_at

### Login Logs Table
- id (PRIMARY KEY)
- username
- status (success/failed/password_verified)
- ip_address
- timestamp

## Future Enhancements

- Email-based OTP
- SMS-based MFA
- Role-based access control
- Account lockout after failed attempts
- Password reset functionality
- Admin dashboard
- Cloud deployment

## Academic Information

This project is submitted in partial fulfillment of the requirements for the award of "Diploma in Computer Science & Engineering" at GMIT Polytechnic for the Academic Year 2025-2026.

## License

This is an academic project developed for educational purposes.
