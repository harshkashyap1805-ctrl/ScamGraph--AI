# ScamGraph AI — REST API Reference

Base URL: `http://localhost:8080`  
Auth: `Authorization: Bearer <jwt>`

---

## Auth

### POST /api/auth/register
```json
// Request
{ "email": "user@example.com", "password": "Secret@123", "name": "Alice" }

// Response 201
{ "id": 1, "email": "user@example.com", "role": "USER" }
```

### POST /api/auth/login
```json
// Request
{ "email": "user@example.com", "password": "Secret@123" }

// Response 200
{ "token": "eyJ...", "expiresIn": 86400000, "role": "USER" }
```

---

## Detection

### POST /api/detect/message
```json
// Request
{ "text": "URGENT: Your account will be blocked. Click http://bit.ly/win1k" }

// Response 200
{
  "label": "SCAM",
  "confidence": 0.94,
  "riskScore": 87,
  "riskBand": "HIGH",
  "explanations": ["Contains urgency words", "Shortened URL detected"],
  "indicators": {
    "urls": ["http://bit.ly/win1k"],
    "domains": ["bit.ly"],
    "phones": [],
    "upiIds": []
  }
}
```

### POST /api/detect/url
```json
// Request
{ "url": "http://sbi-secure-login.tk/verify" }

// Response 200
{
  "label": "MALICIOUS",
  "confidence": 0.91,
  "riskScore": 92,
  "riskBand": "CRITICAL",
  "explanations": ["Suspicious TLD (.tk)", "Brand impersonation (sbi)", "HTTP not HTTPS"],
  "features": {
    "urlLength": 34, "dotCount": 3, "hasIpAddress": false,
    "hasSuspiciousTld": true, "isHttps": false, "hasPort": false,
    "specialCharCount": 2, "subdomainCount": 2
  }
}
```

---

## Reports

### POST /api/reports
```json
// Request
{
  "title": "Fake SBI login page",
  "description": "Received SMS with link to fake SBI site",
  "rawText": "Your SBI account is locked. Login at http://sbi-secure-login.tk/verify",
  "reporterContact": "+91-9876543210"  // optional; masked before storage
}

// Response 201
{ "id": 42, "clusterId": 3, "duplicate": false }
// or 409 if duplicate
```

### GET /api/reports?page=0&size=20
```json
{
  "content": [ { "id": 42, "title": "...", "riskBand": "CRITICAL", "createdAt": "..." } ],
  "totalElements": 120,
  "totalPages": 6
}
```

---

## Graph

### GET /api/graph/nodes
```json
[
  { "id": "domain:sbi-secure-login.tk", "type": "DOMAIN", "value": "sbi-secure-login.tk", "reportCount": 5 }
]
```

### GET /api/graph/edges
```json
[
  { "source": "domain:sbi-secure-login.tk", "target": "phone:+91-98XXX-XX210", "weight": 3 }
]
```

### GET /api/graph/clusters
```json
[
  { "clusterId": 1, "nodeCount": 12, "reportCount": 7, "topIndicator": "sbi-secure-login.tk" }
]
```

---

## Dashboard

### GET /api/dashboard/stats
```json
{
  "totalReports": 120,
  "scamCount": 95,
  "clusterCount": 5,
  "topDomains": [{"domain":"sbi-secure-login.tk","count":5}],
  "trend": [{"date":"2024-01-15","count":8}]
}
```

---

## Admin

### GET /api/admin/users  _(ADMIN role required)_
```json
[{ "id": 1, "email": "...", "role": "USER", "createdAt": "..." }]
```
