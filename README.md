# Vulnerability Assessment & Penetration Testing (VAPT) Report

**Target Application:** MSTU University (`mstu.offenso.local`)  
**Assessor:** Deepak Manoj (ADIS 11th Batch)  
**Assessment Scope:** Web Application & API Security Assessment (Controlled Lab Environment)

---

## Table of Contents
1. [Clickjacking Vulnerability](#1-clickjacking-vulnerability)
2. [Attendance Manipulation (Business Logic Flaw)](#2-attendance-manipulation-business-logic-flaw)
3. [Stored Cross-Site Scripting (XSS) Vulnerability](#3-stored-cross-site-scripting-xss-vulnerability)
4. [Insufficient Server-Side Validation & Improper Date Logic](#4-insufficient-server-side-validation--improper-date-logic)
5. [Payment Initiation Logic Validation Weakness](#5-payment-initiation-logic-validation-weakness)

---

## Summary of Findings

| # | Vulnerability | Affected Component | Severity | CVSS v3.1 Score |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Clickjacking (UI Redressing) | Web Application UI (`/`) | Medium | 6.8 |
| 2 | Attendance Manipulation | `/api/attendance/mark` | Medium | 5.4 |
| 3 | Stored Cross-Site Scripting (XSS) | Support Ticket Messaging | High | 7.4 |
| 4 | Improper Date Logic Validation | Leave Request Module | Medium | 5.3 |
| 5 | Payment Initiation Logic Weakness | `/api/payment/initiate` | High | 8.2 |

---

## 1. Clickjacking Vulnerability

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `http://offenso.local` (Research university website) |
| **Affected Component** | Web application user interface rendering |
| **Related Reference** | CVE-2018-16056 (Clickjacking via missing `X-Frame-Options`) |
| **Severity / Risk Rating** | Medium |
| **CVSS v3.1 Score** | 6.8 |
| **Protocol / Port** | HTTP / 80 |

### Description
The application does not implement anti-clickjacking defenses such as `X-Frame-Options` or `Content-Security-Policy` (`frame-ancestors`) headers. Due to this misconfiguration, the application can be embedded inside an `<iframe>` on a malicious website, allowing an attacker to trick users into clicking hidden or disguised elements.

### Proof of Concept (PoC)
1. Create a malicious HTML page locally and embed `http://offenso.local` inside an invisible `<iframe>`.
2. Overlay a deceptive button (such as *"Click here to win a prize"*) above an interactive element on the embedded frame.
3. Clicking the decoy button triggers the underlying action on the legitimate university application without the user's knowledge.

### Screenshot Evidence
![Clickjacking Proof of Concept](image5.png)

### Impact
* Unauthorized user actions performed within authenticated sessions
* Potential account manipulation and loss of user trust

### Recommendation
* Implement `X-Frame-Options: DENY` or `SAMEORIGIN`.
* Configure Content Security Policy with `frame-ancestors 'none'`.
* Regularly audit HTTP security headers.

### Classification & Conclusion
* **OWASP Top 10:** A05:2021 – Security Misconfiguration  
* **CWE:** CWE-1021 – Improper Restriction of Rendered UI Layers or Frame  
* **Conclusion:** Adding standard frame-protection response headers will immediately mitigate this UI redressing risk.

---

## 2. Attendance Manipulation (Business Logic Flaw)

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `mstu.offenso.local` (Research university website) |
| **Affected Component** | Attendance submission endpoint (`/api/attendance/mark`) |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | Medium |
| **CVSS v3.1 Score** | 5.4 |
| **Protocol / Port** | HTTP / HTTPS |

### Description
The `/api/attendance/mark` endpoint trusts client-supplied parameters without adequate server-side validation or authorization checks. Intercepting and modifying the attendance submission request allows attendance status and dates to be altered arbitrarily.

### Proof of Concept (PoC)
1. Intercept the attendance submission request using a proxy tool.
2. Send a modified `POST` request to `/api/attendance/mark`:
   ```json
   POST /api/attendance/mark

   {
     "status": "Present",
     "date": "2026-02-12"
   }
   ```
3. Observe the server accepting the manipulated payload and updating the attendance record.

### Screenshot Evidence
![Attendance Manipulation Proof of Concept](image7.png)

### Impact
* Unauthorized attendance modification and academic record tampering
* Compromise of attendance tracking integrity and potential privilege misuse

### Recommendation
* Enforce strict server-side parameter validation and role-based authorization checks.
* Restrict editable date/time windows on the backend and log all attendance modifications.

### Classification & Conclusion
* **OWASP Top 10:** A01:2021 – Broken Access Control / A04:2021 – Insecure Design  
* **CWE:** CWE-840 – Business Logic Errors  
* **Conclusion:** Strengthening server-side authorization and date-window enforcement will preserve attendance record integrity.

---

## 3. Stored Cross-Site Scripting (XSS) Vulnerability

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `mstu.offenso.local` (Research university website) |
| **Affected Component** | Support ticket reply / messaging functionality |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 7.4 |

### Description
The support ticket messaging feature stores untrusted user input on the server and renders it in the DOM without proper sanitization or output encoding. When the ticket conversation is viewed, injected JavaScript executes automatically in the victim's browser.

### Proof of Concept (PoC)
1. Navigate to **Support → New Ticket / Reply**.
2. Insert the following payload into the message field and submit:
   ```html
   <img src=x onerror=alert(1)>
   ```
3. Open or reload the ticket thread—the stored payload executes automatically and triggers a JavaScript alert popup.

### Screenshot Evidence
![Stored XSS Proof of Concept](image1.png)

### Impact
* Arbitrary JavaScript execution in victim browsers
* Session cookie theft, unauthorized actions on behalf of users, and UI defacement

### Recommendation
* Implement server-side input sanitization and context-aware output encoding before rendering user-generated content.
* Deploy a strict Content Security Policy (CSP) header.

### Classification & Conclusion
* **OWASP Top 10:** A03:2021 – Injection  
* **CWE:** CWE-79 – Improper Neutralization of Input During Web Page Generation  
* **Conclusion:** Proper input filtering and output encoding must be implemented to prevent stored XSS exploitation.

---

## 4. Insufficient Server-Side Validation & Improper Date Logic

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `mstu.offenso.local` (Research university website) |
| **Affected Component** | Leave request submission module & backend date processing |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | Medium |
| **CVSS v3.1 Score** | 5.3 |
| **Protocol / Port** | HTTP / HTTPS |

### Description
The leave request submission module fails to properly validate and process user-submitted date parameters on the backend. Submitting a leave request with a selected future or current date results in a recorded entry reflecting an earlier, unintended date.

### Proof of Concept (PoC)
1. Navigate to **Attendance → Leave Request** and select a future or current date.
2. Submit the leave request and open **Leave History**.
3. Observe that the recorded leave entry reflects a mismatched, earlier date than the one submitted.

### Screenshot Evidence
![Improper Date Logic Proof of Concept](image6.png)

### Impact
* Unauthorized leave backdating and manipulation of attendance records
* Academic record inaccuracies and loss of system reliability

### Recommendation
* Enforce strict server-side validation of submitted dates and reject unauthorized backdated entries.
* Implement integrity checks comparing submitted parameters against stored database records.

### Classification & Conclusion
* **OWASP Top 10:** A04:2021 – Insecure Design  
* **CWE:** CWE-840 – Business Logic Errors  
* **Conclusion:** Correcting backend date parsing and validation logic will prevent attendance record inconsistencies.

---

## 5. Payment Initiation Logic Validation Weakness

### Scope & Details

| Attribute | Value |
| :--- | :--- |
| **Host / URL** | `mstu.offenso.local` (Research university website) |
| **Affected Component** | Payment initiation endpoint (`/api/payment/initiate`) |
| **CVE** | Not assigned |
| **Severity / Risk Rating** | High / Critical |
| **CVSS v3.1 Score** | 8.2 |
| **Protocol / Port** | HTTP / HTTPS |

### Description
The `/api/payment/initiate` endpoint trusts client-supplied financial parameters instead of enforcing server-side fee calculation. When the `amount` parameter is modified to `null` in transit, the server accepts the request and generates a signed payment URL with a payable total of `₹0.00`.

### Proof of Concept (PoC)
1. Intercept the payment initiation request (`POST /api/payment/initiate`) using a proxy tool.
2. Modify the JSON payload so that `amount` is set to `null`:
   ```json
   POST /api/payment/initiate

   {
     "amount": null,
     "description": "MS Uni Fee - Sem 2",
     "semester": 2
   }
   ```
3. Forward the request and open the returned signed payment link—the checkout page displays **Total Amount: ₹0.00**.

### Screenshot Evidence

*Intercepted `/api/payment/initiate` request with `amount: null`:*  
![Payment Initiation Request Manipulation](image2.png)

*Generated payment checkout showing `Total Amount: ₹0.00`:*  
![Payment Checkout Total Zero](image4.png)

### Impact
* Complete fee payment bypass and direct financial loss to the institution
* Transaction integrity compromise and unauthorized fee clearance

### Recommendation
• Calculate all tuition and semester fee amounts strictly on the server based on authenticated student records.
• Reject null, zero, negative, or client-supplied pricing parameters in payment initiation requests.
• Log and alert on anomalous payment initiation payloads.

Classification & Conclusion

• OWASP Top 10: A01:2021 – Broken Access Control / A04:2021 – Insecure Design
• CWE: CWE-840 – Business Logic Errors
• Conclusion: Server-side fee lookup and strict parameter rejection are required immediately to secure payment workflows.
