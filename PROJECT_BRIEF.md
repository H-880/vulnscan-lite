### **Project Overview**

**Case Study: VulnScan Lite**

Every day, thousands of new websites are launched with basic security flaws: missing HTTPS, exposed server headers, or outdated WordPress plugins. Owners often don't know they are vulnerable until they are hacked. 

"VulnScan Lite" allows a user to input a URL (e.g., `myblog.com`) and receive an instant "Health Report" grading their security posture. 

As a **Security Software Engineer Intern**, you will build a **Scanner Engine**. You will write Python scripts that perform HTTP requests, parse headers, and analyze HTML content to detect misconfigurations without performing aggressive attacks (making it safe and legal).

---

### **Key Objectives & Technical Architecture**

#### **Phase 1: The Scanning Engine (Python)**
*   **The Worker:** You need an asynchronous worker (using **Celery** or **RQ**) to handle the scans so the web server doesn't freeze.
*   **Module 1: Header Analysis:**
    *   Check for security headers: `Content-Security-Policy`, `X-Frame-Options`, `Strict-Transport-Security`.
    *   *Grading:* +10 points for each present, -10 for missing.
*   **Module 2: SSL/TLS Inspection:**
    *   Use the `ssl` library to connect and verify the certificate validity, expiration date, and cipher strength.
*   **Module 3: CMS Detection:**
    *   Analyze HTML meta tags (`<meta name="generator" ...>`) and HTTP headers (`X-Powered-By`) to identify if the site is running an outdated version of WordPress, Drupal, etc.

#### **Phase 2: Reporting & Visualization**
*   **The Report Card:** Don't just show data; interpret it. 
    *   *Visuals:* A Gauge Chart showing a score (e.g., "Grade: B+").
    *   *Details:* A table listing "Passed Checks" and "Failed Checks".
*   **Remediation:** For every failure, provide a "How to Fix" snippet (e.g., "Add this line to your Nginx config...").

#### **Phase 3: Job Queue Management**
*   **Async Architecture:** Scanning takes time (10-30 seconds). 
    *   *Frontend:* Poll the status endpoint (`GET /api/scan/:id/status`) every 2 seconds until the scan is complete.
    *   *Backend:* Redis queue manages the jobs.

#### **Phase 4: PDF Export & History**
*   **Downloadable Reports:** Generate a professional PDF summary of the findings.
*   **Scan History:** Allow logged-in users to see how their security score has improved over time.

---

### **Prerequisites**

*   **Languages:** Python (best for networking scripts).
*   **Frontend:** React.js.
*   **Backend:** Flask/FastAPI.
*   **Tools:** Celery/Redis (Task Queue), Requests/BeautifulSoup (Scraping), SSL module.

---

### **Deliverables**

**1. The GitHub Repository**
*   **Scanner Core:** A dedicated package (`/scanner`) containing the check modules.
*   **API:** The web server handling requests and queuing jobs.

**2. The Live Application**
*   Deployed. 
*   **Disclaimer:** A prominent banner stating "Only scan websites you own. This tool performs passive analysis only."

**3. Scanning Logic Documentation**
*   Explain what specific headers and patterns you are looking for.

---

### **Project Timeline & Deadlines**

*   **Week 1: The Scanner Core**
    *   *Goal:* The Scripts.
    *   *Tasks:* Write the Python functions to fetch headers, check SSL, and parse HTML. Output the results as a JSON object.

*   **Week 2: Async Architecture**
    *   *Goal:* Non-Blocking.
    *   *Tasks:* Set up Redis and Celery. Create the API endpoint to trigger a scan (push to queue) and check status (read from Redis). Connect the React frontend.

*   **Week 3: The Report Interface**
    *   *Goal:* User Experience.
    *   *Tasks:* Build the Results Page. Implement the Scoring Logic (0-100). Write the "Remediation Tips" database.

*   **Week 4: PDF & Polish**
    *   *Goal:* Delivery.
    *   *Tasks:* Build the PDF generator. Add Rate Limiting (to prevent abuse). Final deployment.

## Resource-pack implementation notes
These fixtures support offline evaluation without issuing requests. Header presence alone does not prove correct policy. Software banners are unverified hints, not proof of a vulnerable version; do not ship stale vulnerability claims. Define a documented 0–100 teaching score and show coverage separately. Only fetch authorized targets; protect the scanner from SSRF and DNS rebinding.
