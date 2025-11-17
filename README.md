# AI Code Generator Security Instructions Repository

## 📋 Overview

This repository contains comprehensive security guidelines for AI-assisted code generation across multiple programming languages, frameworks, and infrastructure technologies. Each instruction file is designed to guide AI code generators (like GitHub Copilot, ChatGPT, Claude, etc.) to produce secure, production-ready code following industry-standard security best practices.

## 🎯 Purpose

The primary goal of this repository is to provide **structured security instructions** that can be used as:
- **Reference guides** for AI code generators
- **Security checklists** for development teams
- **Training materials** for secure coding practices
- **Code review standards** for security audits

All guidelines follow:
- ✅ **OWASP Top 10** (2021) / **OWASP Mobile Top 10** (2024)
- ✅ **SANS/CWE Top 25** Most Dangerous Software Weaknesses
- ✅ **ISO 27034** Application Security Standards
- ✅ Industry best practices for secure software development

---

## 📁 Repository Structure

```
copilot_security/
├── README.md (this file)
├── iac-security-copilot-instructions.md
├── java-spring-security-copilot-instructions.md
├── php-symfony-security-copilot-instructions.md
├── python-django-security-copilot-instructions.md
├── kotlin-android-security-copilot-instructions.md
├── swift-ios-security-copilot-instructions.md
└── dotnet-csharp-security-copilot-instructions.md
```

---

## 📚 Instruction Files

### 1. Infrastructure as Code (IaC) Security
**File**: `iac-security-copilot-instructions.md`  
**Technologies Covered**:
- Terraform (1.6+)
- Pulumi (Python/TypeScript)
- Ansible
- AWS CDK (TypeScript/Python)
- Docker
- Kubernetes

**Key Topics**:
- State file security and encryption
- Secrets management (AWS Secrets Manager, HashiCorp Vault, Azure Key Vault)
- Network security (VPC, Security Groups, NACLs)
- IAM policies and least privilege
- Container security and image scanning
- Kubernetes RBAC and NetworkPolicies
- CI/CD security scanning (TFSec, Checkov, Trivy, KICS)

**Use Cases**:
- Cloud infrastructure provisioning
- Container orchestration
- Infrastructure automation
- Multi-cloud deployments

---

### 2. Java & Spring Framework Security
**File**: `java-spring-security-copilot-instructions.md`  
**Technologies Covered**:
- Java 17+
- Spring Framework 6.4
- Spring Boot 3.x
- Spring Security 6.4
- JPA/Hibernate

**Key Topics**:
- SQL injection prevention with JPA
- XSS prevention with input encoding
- Spring Security configuration
- JWT authentication and authorization
- Password hashing (BCrypt/Argon2)
- Method-level security (@PreAuthorize)
- AES-GCM encryption
- CSRF protection
- Secure session management
- Rate limiting

**Use Cases**:
- RESTful API development
- Microservices architecture
- Enterprise applications
- Web applications with authentication

---

### 3. PHP & Symfony Framework Security
**File**: `php-symfony-security-copilot-instructions.md`  
**Technologies Covered**:
- PHP 8.2+
- Symfony 6.4
- Doctrine ORM 2.17
- Twig templating engine

**Key Topics**:
- SQL injection prevention with Doctrine
- XSS prevention with Twig auto-escaping
- Symfony Security bundle configuration
- Password hashing (Argon2id)
- JWT authentication
- Voter-based authorization
- AES-256-GCM encryption
- CSRF protection
- File upload validation
- Security headers

**Use Cases**:
- Web applications
- Content management systems
- E-commerce platforms
- API backends

---

### 4. Python & Django Framework Security
**File**: `python-django-security-copilot-instructions.md`  
**Technologies Covered**:
- Python 3.11+
- Django 4.2+
- Django REST Framework
- PostgreSQL/MySQL

**Key Topics**:
- Django ORM query safety
- Template auto-escaping
- Django security middleware
- Authentication with account lockout
- JWT with Django REST Framework
- AES-GCM encryption with cryptography library
- CSRF and XSS protection
- Rate limiting
- Secure session management
- Content Security Policy

**Use Cases**:
- Web applications
- REST APIs
- Admin panels
- Data-driven applications

---

### 5. Kotlin Android Development Security
**File**: `kotlin-android-security-copilot-instructions.md`  
**Technologies Covered**:
- Kotlin for Android
- Android SDK (API 26+, targeting 34)
- AndroidX Security Crypto
- Room with SQLCipher
- OkHttp/Retrofit

**Key Topics**:
- Secure data storage (EncryptedSharedPreferences)
- Android Keystore usage
- Biometric authentication
- SSL/certificate pinning
- JWT validation
- Input validation
- AES-GCM encryption
- ProGuard/R8 obfuscation
- Root detection
- Tamper detection
- Secure logging

**Use Cases**:
- Mobile applications
- Banking/financial apps
- Healthcare applications
- Apps handling sensitive data

---

### 6. Swift iOS Development Security
**File**: `swift-ios-security-copilot-instructions.md`  
**Technologies Covered**:
- Swift 5.9+
- iOS 16+
- UIKit/SwiftUI
- Core Data
- URLSession/Alamofire

**Key Topics**:
- Keychain storage
- Core Data encryption
- Biometric authentication (Face ID/Touch ID)
- Certificate pinning
- JWT validation
- Input validation
- CryptoKit encryption (AES-GCM)
- Jailbreak detection
- Debugger detection
- Screenshot prevention
- App Transport Security (ATS)

**Use Cases**:
- iOS mobile applications
- Enterprise apps
- Financial/healthcare apps
- Apps requiring high security

---

### 7. .NET C# & .NET Core Security
**File**: `dotnet-csharp-security-copilot-instructions.md`  
**Technologies Covered**:
- .NET 8.0
- ASP.NET Core
- Entity Framework Core
- ASP.NET Core Identity

**Key Topics**:
- SQL injection prevention with EF Core
- Input validation with Data Annotations
- ASP.NET Core Identity configuration
- JWT authentication
- Authorization policies
- Data Protection API
- AES encryption
- CSRF and XSS protection
- HTTPS configuration and HSTS
- Security headers middleware
- Rate limiting
- File upload security

**Use Cases**:
- Web applications
- RESTful APIs
- Microservices
- Enterprise applications

---

## 🚀 How to Use This Repository

### For AI Code Generation

#### Option 1: Context-Based Generation
When using AI code generators (GitHub Copilot, ChatGPT, Claude, etc.), provide the relevant instruction file as context:

```
I'm building a Spring Boot application. Please follow the security 
guidelines in java-spring-security-copilot-instructions.md to implement 
a secure user authentication endpoint.
```

#### Option 2: Copy-Paste Instructions
Copy relevant sections from the instruction files and paste them into your AI chat:

```
Based on these security guidelines for Django:
[paste relevant sections from python-django-security-copilot-instructions.md]

Please implement a secure user registration view with proper input validation.
```

#### Option 3: Reference During Development
Keep the instruction files open while coding and reference specific sections:
- **Input Validation**: Section 1
- **Authentication**: Section 2
- **Cryptography**: Section 3
- **etc.**

---

### For Development Teams

#### 1. Security Code Reviews
Use the instruction files as **checklists** during code reviews:
- ✅ Are all inputs validated?
- ✅ Is SQL injection prevented?
- ✅ Are passwords properly hashed?
- ✅ Is HTTPS enforced?
- ✅ Are security headers configured?

#### 2. Pre-Deployment Checklist
Each instruction file includes a **Security Checklist** section. Use it before production deployment.

#### 3. Training Material
Use these files to train developers on:
- Secure coding practices
- Framework-specific security features
- Common vulnerabilities and prevention

#### 4. Security Standards
Adopt these guidelines as your organization's security coding standards.

---

## 🔍 Common Security Topics Across All Files

### 1. **Input Validation & Sanitization**
- Email, password, username validation
- SQL injection prevention
- XSS prevention
- Path traversal prevention
- Command injection prevention

### 2. **Authentication & Authorization**
- Secure password hashing
- JWT implementation
- Session management
- Multi-factor authentication
- Role-based access control (RBAC)
- Policy-based authorization

### 3. **Cryptography**
- AES-GCM encryption
- Password hashing (BCrypt, Argon2, PBKDF2)
- Secure random generation
- HMAC for data integrity
- Key management

### 4. **Secure Communication**
- HTTPS/TLS configuration
- Certificate pinning
- Security headers (CSP, HSTS, X-Frame-Options, etc.)
- CORS configuration

### 5. **Error Handling & Logging**
- Secure error messages (no sensitive data exposure)
- Structured logging
- Security event monitoring
- No sensitive data in logs

### 6. **File Upload Security**
- File type validation
- File size limits
- Content verification
- Malware scanning
- Secure storage

### 7. **Rate Limiting & DDoS Protection**
- Request throttling
- Account lockout
- CAPTCHA integration
- IP-based rate limiting

### 8. **Dependency Management**
- Vulnerability scanning
- Package updates
- Dependency pinning
- Security advisories

---

## 📖 Quick Reference Guide

### By Security Concern

| Security Concern | Relevant Files |
|-----------------|----------------|
| **SQL Injection** | All application development files |
| **XSS** | All web/mobile development files |
| **Authentication** | All application development files |
| **Password Security** | All application development files |
| **API Security** | Java, PHP, Python, .NET files |
| **Mobile Security** | Kotlin Android, Swift iOS files |
| **Cloud Security** | IaC security file |
| **Container Security** | IaC security file |
| **Secrets Management** | IaC security file + all dev files |

### By Technology Stack

| Stack | Primary File | Secondary Files |
|-------|-------------|----------------|
| **AWS Infrastructure** | IaC security | - |
| **Azure Infrastructure** | IaC security | - |
| **GCP Infrastructure** | IaC security | - |
| **Docker/K8s** | IaC security | - |
| **Java Backend** | Java Spring | - |
| **PHP Backend** | PHP Symfony | - |
| **Python Backend** | Python Django | - |
| **.NET Backend** | .NET C# | - |
| **Android App** | Kotlin Android | - |
| **iOS App** | Swift iOS | - |

---

## 🛠️ Implementation Examples

### Example 1: Secure REST API Endpoint

**Scenario**: Create a secure user registration endpoint in Spring Boot

**Steps**:
1. Open `java-spring-security-copilot-instructions.md`
2. Navigate to **Section 1: Input Validation**
3. Navigate to **Section 2: Authentication & Authorization**
4. Follow the code examples for:
   - DTO validation
   - Password hashing
   - User creation

**AI Prompt**:
```
Using the security guidelines from java-spring-security-copilot-instructions.md,
create a secure user registration endpoint with:
- Email and password validation
- Password hashing with BCrypt
- Input sanitization
- Proper error handling
```

---

### Example 2: Secure Mobile Data Storage

**Scenario**: Store user authentication token in Android app

**Steps**:
1. Open `kotlin-android-security-copilot-instructions.md`
2. Navigate to **Section 1: Secure Data Storage**
3. Use **EncryptedSharedPreferences** example
4. Implement token storage

**AI Prompt**:
```
Following kotlin-android-security-copilot-instructions.md,
implement secure token storage using EncryptedSharedPreferences
with proper error handling.
```

---

### Example 3: Infrastructure as Code with Terraform

**Scenario**: Create secure AWS VPC with Terraform

**Steps**:
1. Open `iac-security-copilot-instructions.md`
2. Navigate to **Section 3: Network Security**
3. Follow VPC configuration examples
4. Implement security groups and NACLs

**AI Prompt**:
```
Using iac-security-copilot-instructions.md,
create a secure AWS VPC with Terraform including:
- Private and public subnets
- Security groups with least privilege
- Network ACLs
- NAT gateway for private subnet
```

---

## ⚠️ Important Security Notes

### What These Files DO
✅ Provide **secure coding patterns** and examples  
✅ Cover **common vulnerabilities** and prevention  
✅ Include **framework-specific** security implementations  
✅ Offer **production-ready** code examples  
✅ Follow **industry standards** (OWASP, SANS, ISO)

### What These Files DON'T DO
❌ Replace **security testing** (penetration testing, code audits)  
❌ Cover **every possible vulnerability**  
❌ Guarantee **100% security** (defense in depth required)  
❌ Replace **security training** for developers  
❌ Address **organization-specific** security requirements

### Additional Security Measures Required
- Regular security audits
- Penetration testing
- Vulnerability scanning
- Security monitoring and alerting
- Incident response planning
- Security awareness training
- Third-party security assessments

---

## 🔄 Maintenance & Updates

### Update Frequency
- **Quarterly reviews** of security standards
- **Immediate updates** for critical vulnerabilities
- **Annual reviews** of framework versions and best practices

### Version Information
Each instruction file includes:
- Version number
- Last updated date
- Review frequency

### Contributing
To suggest improvements or report security issues:
1. Review the relevant instruction file
2. Document the security concern or improvement
3. Provide references (CVE, security advisory, etc.)
4. Submit with clear examples

---

## 📚 External Resources

### OWASP Resources
- [OWASP Top 10 (2021)](https://owasp.org/www-project-top-ten/)
- [OWASP Mobile Top 10 (2024)](https://owasp.org/www-project-mobile-top-10/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [OWASP Application Security Verification Standard](https://owasp.org/www-project-application-security-verification-standard/)

### Security Standards
- [CWE/SANS Top 25 Most Dangerous Software Weaknesses](https://cwe.mitre.org/top25/)
- [ISO 27034 Application Security](https://www.iso.org/standard/44378.html)
- [NIST Cybersecurity Framework](https://www.nist.gov/cyberframework)

### Framework Documentation
- [Spring Security](https://spring.io/projects/spring-security)
- [Symfony Security](https://symfony.com/doc/current/security.html)
- [Django Security](https://docs.djangoproject.com/en/stable/topics/security/)
- [ASP.NET Core Security](https://docs.microsoft.com/en-us/aspnet/core/security/)
- [Android Security](https://developer.android.com/topic/security)
- [iOS Security](https://developer.apple.com/security/)

---

## 🎓 Learning Path

### Beginner Level
1. Start with **Input Validation** sections in any file
2. Learn about **SQL Injection** and **XSS** prevention
3. Understand **Password Hashing** basics
4. Practice with simple authentication examples

### Intermediate Level
1. Implement **JWT Authentication**
2. Configure **Authorization** policies
3. Set up **Secure Communication** (HTTPS, TLS)
4. Add **Rate Limiting** and **CSRF Protection**

### Advanced Level
1. Implement **Certificate Pinning**
2. Configure **Advanced Encryption** (AES-GCM)
3. Add **Security Monitoring** and **Logging**
4. Implement **Zero Trust** architecture
5. Perform **Security Testing** and **Audits**

---

## 💡 Best Practices

### Development Workflow
1. **Before Starting**: Review relevant instruction file
2. **During Development**: Reference security patterns
3. **Code Review**: Use security checklist
4. **Pre-Deployment**: Complete security checklist
5. **Post-Deployment**: Monitor security logs

### AI Code Generation Tips
1. **Be Specific**: Reference exact sections from instruction files
2. **Provide Context**: Explain your use case and requirements
3. **Validate Output**: Always review AI-generated code
4. **Test Thoroughly**: Don't skip security testing
5. **Stay Updated**: Keep instruction files current

### Security First Mindset
- ✅ **Validate all inputs** - Never trust user data
- ✅ **Use parameterized queries** - Prevent SQL injection
- ✅ **Hash passwords** - Never store plain text passwords
- ✅ **Enforce HTTPS** - Encrypt data in transit
- ✅ **Implement authorization** - Check permissions for every action
- ✅ **Log security events** - Monitor for suspicious activity
- ✅ **Keep dependencies updated** - Patch vulnerabilities promptly
- ✅ **Follow least privilege** - Grant minimum required access

---

## 📞 Support & Feedback

### Getting Help
- Review the relevant instruction file thoroughly
- Check the security checklist section
- Reference OWASP documentation
- Consult framework-specific security guides

### Reporting Issues
If you find security issues or areas for improvement:
- Document the security concern
- Provide code examples (if applicable)
- Reference security advisories or CVEs
- Suggest improvements with justification

---

## 📄 License

These security instruction files are provided as educational resources for secure software development. Use them as guides to implement security best practices in your projects.

---

## 🏆 Credits

Based on industry-standard security frameworks:
- OWASP Foundation
- SANS Institute
- ISO/IEC Standards
- Framework security teams (Spring, Symfony, Django, ASP.NET, Android, iOS)

---

## ⚡ Quick Start Commands

### Check for vulnerabilities in your project

```bash
# Java/Maven
mvn dependency-check:check

# PHP/Composer
composer audit

# Python/pip
pip-audit

# .NET
dotnet list package --vulnerable

# Node.js/npm
npm audit

# Kubernetes
kubesec scan deployment.yaml

# Terraform
tfsec .
```

### Run security scanners

```bash
# Docker image scanning
trivy image your-image:tag

# Infrastructure scanning
checkov -d .

# Code scanning
bandit -r . # Python
brakeman . # Ruby
```

---

**Remember**: Security is not a one-time task but an ongoing process. Use these guidelines as a foundation, but always stay informed about new vulnerabilities and security best practices.

**Last Updated**: November 18, 2025  
**Repository Version**: 1.0
