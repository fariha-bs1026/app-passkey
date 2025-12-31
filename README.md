# Passkey Authentication System

A full-stack authentication system with **Passkey (WebAuthn)**, **Password**, and **OAuth (Google)** authentication methods built with Spring Boot and React.

## Tech Stack

### Backend
- Java 17
- Spring Boot 4.0.1
- Spring Security 6.x
- webauthn4j for WebAuthn/Passkey support
- PostgreSQL
- JWT for session management

### Frontend
- React 19
- Material UI (MUI)
- @simplewebauthn/browser
- Axios

## Features

- **Multiple Authentication Methods**
  - Password-based login
  - Passkey/WebAuthn (Fingerprint, Face ID, Windows Hello, Security Keys)
  - Google OAuth 2.0

- **Unified Account Management**
  - Link multiple auth methods to single account
  - Set password for OAuth-created accounts
  - Add/remove passkeys

- **Security Features**
  - JWT-based authentication with refresh tokens
  - Rate limiting on authentication endpoints
  - Audit logging
  - Recovery codes for account recovery

- **Dark/Light Theme Support**

## Prerequisites

- Java 17+
- Node.js 18+
- PostgreSQL 14+
- Google OAuth credentials (for Google sign-in)

## Setup

### Database

1. Create PostgreSQL database:
```sql
CREATE DATABASE apppasskey;
```

### Backend

1. Navigate to backend directory:
```bash
cd app-passkey
```

2. Configure `application.yml`:
```yaml
spring:
  datasource:
    url: jdbc:postgresql://localhost:5432/apppasskey
    username: postgres
    password: postgres

app:
  jwt:
    secret: your-256-bit-secret-key-here
```

3. Run the application:
```bash
./mvnw spring-boot:run
```

Backend runs on `http://localhost:8080`

### Frontend

1. Navigate to frontend directory:
```bash
cd app-passkey-frontend
```

2. Install dependencies:
```bash
npm install
```

3. Start development server:
```bash
npm start
```

Frontend runs on `http://localhost:3000`

## API Endpoints

### Authentication

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/auth/register` | Register with email/password | No |
| POST | `/api/auth/login` | Login with email/password | No |
| POST | `/api/auth/refresh` | Refresh access token | No |
| POST | `/api/auth/logout` | Logout (revoke refresh token) | Yes |
| GET | `/api/auth/me` | Get current user | Yes |
| GET | `/api/auth/account-status` | Get account auth methods | Yes |
| POST | `/api/auth/set-password` | Set password (for OAuth users) | Yes |
| POST | `/api/auth/change-password` | Change existing password | Yes |

### Passkey/WebAuthn

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/passkey/register/options` | Get registration options | Yes |
| POST | `/api/passkey/register/verify` | Complete registration | Yes |
| POST | `/api/passkey/authenticate/options` | Get authentication options | No |
| POST | `/api/passkey/authenticate/verify` | Complete authentication | No |
| GET | `/api/passkey/list` | List user's passkeys | Yes |
| DELETE | `/api/passkey/{credentialId}` | Delete a passkey | Yes |

### OAuth

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/oauth2/authorization/google` | Initiate Google OAuth flow |
| GET | `/oauth/callback` | OAuth callback (handled by frontend) |

### Recovery

| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/recovery/generate` | Generate recovery codes | Yes |
| GET | `/api/recovery/count` | Get remaining code count | Yes |
| POST | `/api/recovery/verify` | Verify recovery code | No |

## Authentication Flows

### Password Login
1. User enters email/username and password
2. Backend validates credentials
3. Returns JWT access token and refresh token
4. Frontend stores tokens and redirects to dashboard

### Passkey Login
1. User clicks "Sign in with Biometrics"
2. Backend generates authentication options
3. Browser prompts for biometric verification
4. Backend verifies the response
5. Returns JWT tokens on success

### Google OAuth Login
1. User clicks "Sign in with Google"
2. Redirects to Google consent screen
3. Google redirects back with authorization code
4. Backend exchanges code for user info
5. Creates/updates user and returns JWT tokens

### Setting Password for OAuth Users
1. OAuth user tries password login
2. Gets "Password login not available" message
3. Clicks "Sign in with Google & Set Password"
4. After Google auth, redirected to Set Password page
5. User sets password
6. Can now login with either method

## Project Structure

### Backend
```
src/main/java/com/fariha/apppasskey/
├── config/          # Configuration classes
├── controller/      # REST controllers
├── dto/             # Request/Response DTOs
├── entity/          # JPA entities
├── exception/       # Custom exceptions
├── repository/      # JPA repositories
├── security/        # Security components
│   └── oauth2/      # OAuth2 handlers
└── service/         # Business logic
```

### Frontend
```
src/
├── api/             # API client and endpoints
├── components/      # React components
├── context/         # React context providers
├── hooks/           # Custom hooks
├── pages/           # Page components
├── services/        # Business logic services
└── theme/           # MUI theme configuration
```

## Environment Variables

### Backend (application.yml)
- `spring.datasource.url` - PostgreSQL connection URL
- `spring.datasource.username` - Database username
- `spring.datasource.password` - Database password
- `app.jwt.secret` - JWT signing secret (min 256 bits)
- `app.jwt.access-expiration` - Access token expiry (ms)
- `app.jwt.refresh-expiration` - Refresh token expiry (ms)

### Google OAuth
Configure in `application.yml`:
```yaml
spring:
  security:
    oauth2:
      client:
        registration:
          google:
            client-id: your-client-id
            client-secret: your-client-secret
```

## License

MIT
