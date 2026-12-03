# ScamGraph AI — Viva Questions & Answers

## Section 1: Project Overview

**Q1: What is ScamGraph AI?**
> ScamGraph AI is an AI-powered cybersecurity web application that detects digital scams (SMS phishing, phishing URLs, impersonation attempts) and discovers hidden relationships between fraud incidents using graph-based analysis. The core innovation is the Fraud Relationship Mapping engine, which connects incidents that share common evidence like domains, phone numbers, or email addresses.

**Q2: What problem does ScamGraph AI solve?**
> Traditional fraud detection tools analyze each suspicious incident in isolation. ScamGraph AI goes further by identifying that multiple separate reports might belong to the same fraud campaign by detecting shared infrastructure (same domain, same phone number, same URL). This provides threat intelligence rather than just individual alerts.

**Q3: What is the central innovation of this project?**
> The Fraud Relationship Mapping engine. When Report A contains "fakehdfcbank.com" and Report B contains an SMS mentioning the same domain, the system automatically detects the shared indicator, calculates a relationship strength score (80 points for same domain), and displays this connection in the Cytoscape.js fraud graph. Users can click any node to understand why two incidents are connected.

---

## Section 2: Architecture

**Q4: What is a microservice architecture?**
> A microservice architecture breaks an application into small, independently deployable services that communicate over HTTP/REST. ScamGraph AI has three services: Spring Boot (business logic), Python FastAPI (ML predictions), and React (UI). Each can be developed, tested, and deployed independently.

**Q5: Why is the ML in Python and not Java?**
> Java does not have mature ML/data science libraries comparable to Python's scikit-learn, NLTK, numpy, and pandas. Python owns the data science ecosystem. Java handles authentication, database operations, and business logic well. By keeping them separate, we get the best of both languages. Java calls Python over HTTP REST — they never share memory or process space.

**Q6: How does Java call Python?**
> Through an HTTP REST call. MLMicroserviceClient.java uses Spring's RestTemplate to send a POST request to http://localhost:8000/api/ml/analyze-message. Python's FastAPI service processes the request and returns JSON. This is exactly how any two web services communicate — no special bridge is needed.

**Q7: What is JWT and why use it instead of sessions?**
> JWT (JSON Web Token) is a self-contained token that carries the user's identity and role. Unlike sessions (stored server-side), JWT is stateless — the server doesn't store it. The client sends it with every request in the Authorization header. This scales better (no shared session store needed) and works with microservices.

---

## Section 3: Database

**Q8: Why PostgreSQL? Why not MySQL or MongoDB?**
> PostgreSQL supports JSONB (binary JSON) for storing ML prediction arrays natively, the INET type for IP addresses, and has excellent support for complex joins needed in the relationship engine. MongoDB is document-oriented and doesn't support foreign keys — the graph relationships require relational constraints.

**Q9: What is the most critical table and why?**
> `threat_indicators` with its composite index on (indicator_type, indicator_value). This index is what makes the fraud graph fast. Without it, finding "all reports that share fakehdfcbank.com" would require scanning every row. With it, it's a constant-time index lookup.

**Q10: Explain the relationship between scam_reports and incident_relationships.**
> ScamReport is a "node" in the graph. IncidentRelationship is an "edge". Each IncidentRelationship has report_a_id and report_b_id (both FK to scam_reports), plus the type of relationship (SHARES_DOMAIN, SHARES_PHONE, etc.) and a strength_score. This is the classic adjacency list representation of a graph in a relational database.

---

## Section 4: Machine Learning

**Q11: What ML algorithms are used and why?**
> Random Forest for final classification: it's an ensemble of decision trees that handles high-dimensional TF-IDF features well, resists overfitting, and provides feature importances for explainability. Naive Bayes is used as a baseline comparison — it's fast, works well with text, but assumes feature independence. TF-IDF converts text to numbers by giving higher scores to words that appear frequently in scam messages but rarely in legitimate ones.

**Q12: What is TF-IDF?**
> TF-IDF (Term Frequency–Inverse Document Frequency) is a text vectorization method. TF measures how often a word appears in a document. IDF measures how rare a word is across all documents. Words like "urgent", "OTP", "verify" score high in scam messages. Words like "the", "is" score low (too common). The result is a numerical vector the ML model can process.

**Q13: What datasets are used for training?**
> Primary: UCI SMS Spam Collection (5574 real SMS messages, labeled spam/ham). Secondary: Kaggle phishing URL datasets. If unavailable, a synthetic dataset is provided — but it has clear limitations stated in the code: synthetic data doesn't represent real-world distribution, so the model won't generalize well to real messages.

**Q14: How do you evaluate the ML model?**
> Accuracy, Precision, Recall, F1-Score, and Confusion Matrix. For fraud detection, Recall is more important than Precision — we prefer to flag a legitimate message (false positive) than miss a real scam (false negative). With the UCI dataset, the Random Forest achieves ~97% accuracy.

**Q15: What is the disclaimer about ML predictions?**
> Every API response includes: "This is an ML prediction, not a confirmed fraud verdict." The system clearly labels ML predictions separately from human-verified confirmed reports. A high risk score means the message has statistical similarity to known scams — it doesn't prove the sender is a criminal.

---

## Section 5: Security

**Q16: How is SQL injection prevented?**
> Spring Data JPA uses parameterized queries for all database operations. We never concatenate user input into SQL strings. Even custom @Query methods use named parameters (:paramName), never string concatenation.

**Q17: How are passwords stored?**
> Using BCrypt with strength factor 10. BCrypt is a one-way adaptive hash function. It automatically generates a random salt for each password, applies 2^10 = 1024 rounds of hashing, and stores the salt+hash together. Even if the database is compromised, passwords cannot be reversed.

**Q18: How is XSS prevented?**
> On the React side: React escapes all dynamic content by default — `{data.username}` renders as text, not HTML. On the Spring Boot side: input validation annotations (@NotBlank, @Size, @Email) reject malformed inputs. We never serve user-submitted content as raw HTML.

**Q19: Why do you never visit submitted URLs?**
> Security and legal reasons. Automatically visiting a submitted URL could: trigger malware downloads, generate traffic to criminal infrastructure (complicating legal investigations), expose the server's IP address to attackers. URL analysis is done purely on the string structure — no HTTP requests are made.

---

## Section 6: Frontend

**Q20: What is Cytoscape.js?**
> Cytoscape.js is an open-source graph visualization library for JavaScript. It renders interactive network graphs with nodes and edges on an HTML canvas. We use it to display the fraud relationship graph. Users can zoom, pan, click nodes to get details, and filter by indicator type or relationship strength.

**Q21: What is React Context and why use it for auth?**
> React Context is a built-in mechanism to share state across components without prop drilling. The AuthContext stores the logged-in user and token. Any component (Sidebar, Navbar, any Page) can call `const { user, logout } = useAuth()` without the parent passing it down. This prevents the "prop drilling problem" where every component needs to pass auth data to its children.

**Q22: What is the Axios interceptor doing?**
> The request interceptor automatically adds `Authorization: Bearer <token>` to every API call, so we don't have to manually add it in every component. The response interceptor catches 401 errors and redirects to the login page when the token expires.

---

## Section 7: Resume Description

**Suggested resume bullet points:**
- Designed and implemented a full-stack cybersecurity intelligence platform using Java Spring Boot, React, and Python FastAPI microservices
- Developed a novel Fraud Relationship Mapping engine that detects connections between fraud incidents using shared indicators (domains, phone numbers, URLs) with weighted evidence scoring
- Built an NLP-based scam detection system using TF-IDF and Random Forest classifier integrated via REST API between Java and Python services
- Implemented interactive fraud network visualization using Cytoscape.js with real-time graph filtering and node detail inspection
- Architected a secure RESTful backend with Spring Security, JWT authentication, BCrypt password hashing, and role-based access control
- Designed a 9-table PostgreSQL schema with optimized composite indexes for high-performance graph traversal queries
