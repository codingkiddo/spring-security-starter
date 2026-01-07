# Spring Security Starter (Beginner → Advanced)

This single Spring Boot app supports two modes via profiles:

- **local**: Username+password login endpoint that issues **RSA-signed JWT access tokens + refresh tokens**.
- **keycloak**: Validates **Keycloak-issued JWTs** (OIDC Resource Server) + maps roles into Spring authorities.

---

## Requirements

- Java 17+
- Maven 3.9+
- Docker (only needed for Keycloak profile)

---

## 1) Run: Local JWT mode (profile = `local`)

Start:
```bash
mvn -q spring-boot:run -Dspring-boot.run.profiles=local
```

### Login (issues access+refresh token)
```bash
curl -s http://localhost:8081/auth/login   -H 'Content-Type: application/json'   -d '{"username":"alice","password":"password"}' | jq
```

### Call secured endpoints
```bash
ACCESS=$(curl -s http://localhost:8081/auth/login -H 'Content-Type: application/json'   -d '{"username":"admin","password":"password"}' | jq -r .accessToken)

curl -s http://localhost:8081/api/me -H "Authorization: Bearer $ACCESS" | jq
curl -s http://localhost:8081/api/admin/stats -H "Authorization: Bearer $ACCESS" | jq
```

### Refresh token (rotates refresh token)
```bash
TOKENS=$(curl -s http://localhost:8081/auth/login -H 'Content-Type: application/json'   -d '{"username":"alice","password":"password"}')

REFRESH=$(echo "$TOKENS" | jq -r .refreshToken)

curl -s http://localhost:8081/auth/refresh   -H 'Content-Type: application/json'   -d "{"refreshToken":"$REFRESH"}" | jq
```

---

## 2) Run: Keycloak mode (profile = `keycloak`)

### Start Keycloak (includes realm import)
```bash
docker compose -f docker-compose.keycloak.yml up -d
```

Keycloak:
- Admin console: http://localhost:8080
- Admin credentials: `admin / admin`

A demo realm is imported automatically:
- Realm: `demo`
- Client: `demo-api` (Direct Access Grants enabled for quick testing)
- Users:
  - `alice / password` (role: USER, tenant_id: t1)
  - `admin / password` (roles: USER, ADMIN, tenant_id: t1)
  - `bob / password` (role: USER, tenant_id: t2)

### Start the app (Keycloak profile)
```bash
mvn -q spring-boot:run -Dspring-boot.run.profiles=keycloak
```

### Get token from Keycloak (password grant, for demo)
```bash
TOKEN=$(curl -s   -X POST "http://localhost:8080/realms/demo/protocol/openid-connect/token"   -H "Content-Type: application/x-www-form-urlencoded"   -d "client_id=demo-api"   -d "grant_type=password"   -d "username=admin"   -d "password=password" | jq -r .access_token)

curl -s http://localhost:8081/api/me -H "Authorization: Bearer $TOKEN" | jq
curl -s http://localhost:8081/api/admin/stats -H "Authorization: Bearer $TOKEN" | jq
```

---

## Endpoints

Public:
- `GET /public/ping`
- `GET /actuator/health`

Local JWT auth (profile `local`):
- `POST /auth/login`
- `POST /auth/refresh`
- `POST /auth/logout`

Secured APIs:
- `GET /api/me` → any authenticated user
- `GET /api/admin/stats` → `ROLE_ADMIN`
- `GET /api/tenant/{tenantId}/devices` → tenant-aware rule

---
