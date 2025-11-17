# AI Code Generator - Java & Spring Framework Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure Java and Spring Framework application development following OWASP Top 10, SANS Top 25, ISO 27034, and industry best practices.

---

## Security Frameworks Reference

### OWASP Top 10 (2021)
1. **A01:2021 - Broken Access Control**
2. **A02:2021 - Cryptographic Failures**
3. **A03:2021 - Injection**
4. **A04:2021 - Insecure Design**
5. **A05:2021 - Security Misconfiguration**
6. **A06:2021 - Vulnerable and Outdated Components**
7. **A07:2021 - Identification and Authentication Failures**
8. **A08:2021 - Software and Data Integrity Failures**
9. **A09:2021 - Security Logging and Monitoring Failures**
10. **A10:2021 - Server-Side Request Forgery (SSRF)**

### SANS/CWE Top 25 Most Dangerous Software Weaknesses
- Out-of-bounds Write/Read
- Improper Input Validation
- SQL Injection
- Cross-site Scripting (XSS)
- Use After Free
- Improper Authentication
- Missing Authorization
- Deserialization of Untrusted Data
- Integer Overflow/Wraparound
- Command Injection

### ISO 27034 Application Security
- Secure development lifecycle
- Application security controls
- Risk assessment and management
- Security verification and validation

---

## 1. Input Validation & Injection Prevention

### SQL Injection Prevention (OWASP A03, CWE-89)

#### ❌ NEVER DO THIS
```java
// Vulnerable to SQL Injection
@GetMapping("/user")
public User getUser(@RequestParam String username) {
    String query = "SELECT * FROM users WHERE username = '" + username + "'";
    return jdbcTemplate.queryForObject(query, new UserRowMapper());
}
```

#### ✅ USE PREPARED STATEMENTS
```java
// Secure using JPA Repository
@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    @Query("SELECT u FROM User u WHERE u.username = :username")
    Optional<User> findByUsername(@Param("username") String username);
}

// Secure using JdbcTemplate with PreparedStatement
@Service
public class UserService {
    private final JdbcTemplate jdbcTemplate;
    
    public User getUserByUsername(String username) {
        String query = "SELECT * FROM users WHERE username = ?";
        return jdbcTemplate.queryForObject(query, 
            new Object[]{username}, 
            new UserRowMapper());
    }
    
    // Using NamedParameterJdbcTemplate (even better)
    public User getUserSecure(String username) {
        String query = "SELECT * FROM users WHERE username = :username";
        MapSqlParameterSource params = new MapSqlParameterSource();
        params.addValue("username", username);
        return namedJdbcTemplate.queryForObject(query, params, new UserRowMapper());
    }
}
```

### Cross-Site Scripting (XSS) Prevention (OWASP A03, CWE-79)

#### Input Validation
```java
import org.springframework.validation.annotation.Validated;
import javax.validation.constraints.*;
import org.hibernate.validator.constraints.SafeHtml;

@RestController
@Validated
public class UserController {
    
    @PostMapping("/user")
    public ResponseEntity<User> createUser(@Valid @RequestBody UserDTO userDTO) {
        // Validation happens automatically
        return ResponseEntity.ok(userService.createUser(userDTO));
    }
}

// DTO with validation
public class UserDTO {
    @NotBlank(message = "Username is required")
    @Size(min = 3, max = 50)
    @Pattern(regexp = "^[a-zA-Z0-9_-]+$", message = "Username contains invalid characters")
    private String username;
    
    @NotBlank
    @Email(message = "Invalid email format")
    private String email;
    
    @NotBlank
    @Size(min = 8, max = 100)
    @Pattern(regexp = "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=]).*$",
             message = "Password must contain uppercase, lowercase, number, and special character")
    private String password;
    
    @SafeHtml(whitelistType = SafeHtml.WhiteListType.NONE)
    private String bio;
}
```

#### Output Encoding
```java
import org.springframework.web.util.HtmlUtils;
import org.owasp.encoder.Encode;

@Service
public class ContentService {
    
    // HTML Context Encoding
    public String renderUserContent(String userInput) {
        return HtmlUtils.htmlEscape(userInput);
    }
    
    // JavaScript Context Encoding (use OWASP Java Encoder)
    public String renderForJavaScript(String userInput) {
        return Encode.forJavaScript(userInput);
    }
    
    // URL Context Encoding
    public String renderForUrl(String userInput) {
        return Encode.forUriComponent(userInput);
    }
    
    // Using Thymeleaf (automatically escapes by default)
    // In template: <p th:text="${userContent}"></p>
}
```

### Command Injection Prevention (CWE-78)

#### ❌ NEVER DO THIS
```java
// Vulnerable to command injection
public void processFile(String filename) {
    Runtime.getRuntime().exec("cat " + filename);
}
```

#### ✅ SAFE APPROACHES
```java
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.List;

public class FileProcessor {
    
    // Use Java APIs instead of system commands
    public String readFileSafe(String filename) throws IOException {
        // Validate filename
        if (!isValidFilename(filename)) {
            throw new IllegalArgumentException("Invalid filename");
        }
        
        Path path = Paths.get("/safe/directory", filename).normalize();
        
        // Prevent path traversal
        if (!path.startsWith("/safe/directory")) {
            throw new SecurityException("Path traversal attempt detected");
        }
        
        return Files.readString(path);
    }
    
    // If you must use ProcessBuilder, use it safely
    public void executeCommandSafely(List<String> allowedCommands, String userInput) 
            throws IOException {
        // Whitelist validation
        if (!allowedCommands.contains(userInput)) {
            throw new SecurityException("Command not allowed");
        }
        
        ProcessBuilder processBuilder = new ProcessBuilder(userInput);
        processBuilder.redirectErrorStream(true);
        Process process = processBuilder.start();
    }
    
    private boolean isValidFilename(String filename) {
        // Only allow alphanumeric, dash, underscore, and dot
        return filename.matches("^[a-zA-Z0-9_.-]+$") && 
               !filename.contains("..") &&
               filename.length() <= 255;
    }
}
```

### Path Traversal Prevention (CWE-22)
```java
import java.nio.file.Path;
import java.nio.file.Paths;

@Service
public class FileService {
    private static final String BASE_DIRECTORY = "/app/uploads";
    
    public File getFile(String filename) throws IOException {
        // Validate input
        if (filename == null || filename.isEmpty()) {
            throw new IllegalArgumentException("Filename cannot be empty");
        }
        
        // Remove any path separators from input
        String sanitized = filename.replaceAll("[^a-zA-Z0-9._-]", "");
        
        // Resolve path and normalize
        Path basePath = Paths.get(BASE_DIRECTORY).toAbsolutePath().normalize();
        Path filePath = basePath.resolve(sanitized).normalize();
        
        // Ensure the resolved path is still within base directory
        if (!filePath.startsWith(basePath)) {
            throw new SecurityException("Path traversal attempt detected");
        }
        
        File file = filePath.toFile();
        if (!file.exists()) {
            throw new FileNotFoundException("File not found");
        }
        
        return file;
    }
}
```

### XML External Entity (XXE) Prevention (CWE-611)
```java
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.SAXParserFactory;
import javax.xml.stream.XMLInputFactory;
import org.xml.sax.XMLReader;

public class SecureXmlParser {
    
    public Document parseXmlSecurely(InputStream xmlStream) 
            throws ParserConfigurationException, SAXException, IOException {
        
        DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
        
        // Disable DTDs completely
        dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        
        // Disable external entities
        dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        
        // Disable external DTDs
        dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
        
        // Disable XInclude
        dbf.setXIncludeAware(false);
        
        // Disable expansion of entity references
        dbf.setExpandEntityReferences(false);
        
        DocumentBuilder db = dbf.newDocumentBuilder();
        return db.parse(xmlStream);
    }
    
    // For SAX Parser
    public void configureSaxParserSecurely(SAXParserFactory spf) 
            throws ParserConfigurationException, SAXException {
        spf.setFeature("http://xml.org/sax/features/external-general-entities", false);
        spf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
        spf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
    }
    
    // For StAX Parser
    public XMLInputFactory createSecureXMLInputFactory() {
        XMLInputFactory xif = XMLInputFactory.newFactory();
        xif.setProperty(XMLInputFactory.SUPPORT_DTD, false);
        xif.setProperty(XMLInputFactory.IS_SUPPORTING_EXTERNAL_ENTITIES, false);
        return xif;
    }
}
```

---

## 2. Authentication & Authorization

### Spring Security Configuration (OWASP A01, A07)

#### Secure Spring Security Setup
```java
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

@Configuration
@EnableWebSecurity
public class SecurityConfig {
    
    @Bean
    public PasswordEncoder passwordEncoder() {
        // Use BCrypt with strength 12 or higher
        return new BCryptPasswordEncoder(12);
    }
    
    @Bean
    public SecurityFilterChain filterChain(HttpSecurity http) throws Exception {
        http
            // CSRF Protection (enabled by default)
            .csrf(csrf -> csrf
                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
            )
            
            // Authorization rules
            .authorizeHttpRequests(auth -> auth
                .requestMatchers("/public/**", "/api/v1/auth/**").permitAll()
                .requestMatchers("/admin/**").hasRole("ADMIN")
                .requestMatchers("/api/**").authenticated()
                .anyRequest().denyAll()  // Deny by default
            )
            
            // Session management
            .sessionManagement(session -> session
                .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                .maximumSessions(1)
                .maxSessionsPreventsLogin(true)
            )
            
            // Security headers
            .headers(headers -> headers
                .contentSecurityPolicy(csp -> csp
                    .policyDirectives("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline';")
                )
                .frameOptions(frame -> frame.deny())
                .xssProtection(xss -> xss.block())
                .httpStrictTransportSecurity(hsts -> hsts
                    .includeSubDomains(true)
                    .maxAgeInSeconds(31536000)
                )
            )
            
            // Exception handling
            .exceptionHandling(ex -> ex
                .authenticationEntryPoint(new HttpStatusEntryPoint(HttpStatus.UNAUTHORIZED))
                .accessDeniedHandler(new CustomAccessDeniedHandler())
            );
        
        return http.build();
    }
}
```

#### JWT Authentication Implementation
```java
import io.jsonwebtoken.*;
import io.jsonwebtoken.security.Keys;
import javax.crypto.SecretKey;

@Service
public class JwtService {
    
    // Use strong key (at least 256 bits for HS256)
    private final SecretKey secretKey = Keys.secretKeyFor(SignatureAlgorithm.HS256);
    private static final long JWT_EXPIRATION = 3600000; // 1 hour
    private static final long REFRESH_EXPIRATION = 86400000; // 24 hours
    
    public String generateToken(UserDetails userDetails) {
        Map<String, Object> claims = new HashMap<>();
        return createToken(claims, userDetails.getUsername(), JWT_EXPIRATION);
    }
    
    private String createToken(Map<String, Object> claims, String subject, long expiration) {
        Date now = new Date();
        Date expiryDate = new Date(now.getTime() + expiration);
        
        return Jwts.builder()
                .setClaims(claims)
                .setSubject(subject)
                .setIssuedAt(now)
                .setExpiration(expiryDate)
                .setIssuer("your-app")
                .signWith(secretKey)
                .compact();
    }
    
    public Claims validateToken(String token) {
        try {
            return Jwts.parserBuilder()
                    .setSigningKey(secretKey)
                    .build()
                    .parseClaimsJws(token)
                    .getBody();
        } catch (ExpiredJwtException e) {
            throw new AuthenticationException("Token expired");
        } catch (UnsupportedJwtException | MalformedJwtException | SignatureException e) {
            throw new AuthenticationException("Invalid token");
        } catch (IllegalArgumentException e) {
            throw new AuthenticationException("Token claims string is empty");
        }
    }
}

@Component
public class JwtAuthenticationFilter extends OncePerRequestFilter {
    
    @Autowired
    private JwtService jwtService;
    
    @Override
    protected void doFilterInternal(HttpServletRequest request, 
                                   HttpServletResponse response, 
                                   FilterChain filterChain) 
            throws ServletException, IOException {
        
        try {
            String jwt = extractJwtFromRequest(request);
            
            if (jwt != null && jwtService.validateToken(jwt) != null) {
                Claims claims = jwtService.validateToken(jwt);
                String username = claims.getSubject();
                
                UsernamePasswordAuthenticationToken authentication = 
                    new UsernamePasswordAuthenticationToken(username, null, authorities);
                
                SecurityContextHolder.getContext().setAuthentication(authentication);
            }
        } catch (Exception e) {
            logger.error("Cannot set user authentication", e);
        }
        
        filterChain.doFilter(request, response);
    }
    
    private String extractJwtFromRequest(HttpServletRequest request) {
        String bearerToken = request.getHeader("Authorization");
        if (StringUtils.hasText(bearerToken) && bearerToken.startsWith("Bearer ")) {
            return bearerToken.substring(7);
        }
        return null;
    }
}
```

#### Method-Level Security
```java
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.access.prepost.PostAuthorize;

@Service
public class DocumentService {
    
    @PreAuthorize("hasRole('ADMIN')")
    public void deleteDocument(Long documentId) {
        documentRepository.deleteById(documentId);
    }
    
    @PreAuthorize("hasRole('USER') and #userId == authentication.principal.id")
    public Document getUserDocument(Long userId, Long documentId) {
        return documentRepository.findByUserIdAndDocumentId(userId, documentId);
    }
    
    @PostAuthorize("returnObject.owner == authentication.principal.username")
    public Document getDocument(Long documentId) {
        return documentRepository.findById(documentId).orElseThrow();
    }
    
    // Custom security expression
    @PreAuthorize("@documentSecurity.canAccess(authentication, #documentId)")
    public Document accessDocument(Long documentId) {
        return documentRepository.findById(documentId).orElseThrow();
    }
}

@Component("documentSecurity")
public class DocumentSecurityService {
    
    public boolean canAccess(Authentication authentication, Long documentId) {
        if (authentication == null) return false;
        
        UserDetails user = (UserDetails) authentication.getPrincipal();
        Document document = documentRepository.findById(documentId).orElse(null);
        
        if (document == null) return false;
        
        // Check ownership or admin role
        return document.getOwner().equals(user.getUsername()) ||
               authentication.getAuthorities().stream()
                   .anyMatch(a -> a.getAuthority().equals("ROLE_ADMIN"));
    }
}
```

### Password Security Best Practices
```java
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.password.DelegatingPasswordEncoder;

@Service
public class PasswordService {
    
    private final PasswordEncoder passwordEncoder;
    private final PasswordValidator passwordValidator;
    
    public PasswordService() {
        // Use Argon2 (recommended) or BCrypt
        Map<String, PasswordEncoder> encoders = new HashMap<>();
        encoders.put("argon2", new Argon2PasswordEncoder());
        encoders.put("bcrypt", new BCryptPasswordEncoder(12));
        
        this.passwordEncoder = new DelegatingPasswordEncoder("argon2", encoders);
    }
    
    public String hashPassword(String plainPassword) {
        validatePassword(plainPassword);
        return passwordEncoder.encode(plainPassword);
    }
    
    public boolean verifyPassword(String plainPassword, String hashedPassword) {
        return passwordEncoder.matches(plainPassword, hashedPassword);
    }
    
    private void validatePassword(String password) {
        // Minimum 12 characters
        if (password.length() < 12) {
            throw new IllegalArgumentException("Password must be at least 12 characters");
        }
        
        // Must contain uppercase, lowercase, digit, special character
        boolean hasUpper = password.chars().anyMatch(Character::isUpperCase);
        boolean hasLower = password.chars().anyMatch(Character::isLowerCase);
        boolean hasDigit = password.chars().anyMatch(Character::isDigit);
        boolean hasSpecial = password.chars().anyMatch(ch -> "!@#$%^&*()_+-=[]{}|;:,.<>?".indexOf(ch) >= 0);
        
        if (!(hasUpper && hasLower && hasDigit && hasSpecial)) {
            throw new IllegalArgumentException(
                "Password must contain uppercase, lowercase, digit, and special character");
        }
        
        // Check against common passwords (implement with library or database)
        if (isCommonPassword(password)) {
            throw new IllegalArgumentException("Password is too common");
        }
    }
    
    // Account lockout mechanism
    @Service
    public class LoginAttemptService {
        private final LoadingCache<String, Integer> attemptsCache;
        private static final int MAX_ATTEMPTS = 5;
        private static final int LOCKOUT_DURATION_MINUTES = 30;
        
        public LoginAttemptService() {
            attemptsCache = CacheBuilder.newBuilder()
                .expireAfterWrite(LOCKOUT_DURATION_MINUTES, TimeUnit.MINUTES)
                .build(new CacheLoader<String, Integer>() {
                    @Override
                    public Integer load(String key) {
                        return 0;
                    }
                });
        }
        
        public void loginSucceeded(String username) {
            attemptsCache.invalidate(username);
        }
        
        public void loginFailed(String username) {
            int attempts = attemptsCache.getUnchecked(username);
            attemptsCache.put(username, attempts + 1);
        }
        
        public boolean isBlocked(String username) {
            return attemptsCache.getUnchecked(username) >= MAX_ATTEMPTS;
        }
    }
}
```

---

## 3. Cryptography & Data Protection (OWASP A02)

### Secure Encryption Implementation
```java
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;

@Service
public class EncryptionService {
    
    private static final String ALGORITHM = "AES";
    private static final String TRANSFORMATION = "AES/GCM/NoPadding";
    private static final int KEY_SIZE = 256;
    private static final int GCM_TAG_LENGTH = 128;
    private static final int GCM_IV_LENGTH = 12;
    
    // Generate strong key
    public SecretKey generateKey() throws NoSuchAlgorithmException {
        KeyGenerator keyGenerator = KeyGenerator.getInstance(ALGORITHM);
        keyGenerator.init(KEY_SIZE, new SecureRandom());
        return keyGenerator.generateKey();
    }
    
    // Encrypt with AES-GCM (provides confidentiality and authenticity)
    public byte[] encrypt(String plaintext, SecretKey key) throws Exception {
        // Generate random IV
        byte[] iv = new byte[GCM_IV_LENGTH];
        SecureRandom random = new SecureRandom();
        random.nextBytes(iv);
        
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.ENCRYPT_MODE, key, parameterSpec);
        
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
        
        // Combine IV and ciphertext
        byte[] encryptedData = new byte[iv.length + ciphertext.length];
        System.arraycopy(iv, 0, encryptedData, 0, iv.length);
        System.arraycopy(ciphertext, 0, encryptedData, iv.length, ciphertext.length);
        
        return encryptedData;
    }
    
    // Decrypt
    public String decrypt(byte[] encryptedData, SecretKey key) throws Exception {
        // Extract IV
        byte[] iv = new byte[GCM_IV_LENGTH];
        System.arraycopy(encryptedData, 0, iv, 0, iv.length);
        
        // Extract ciphertext
        byte[] ciphertext = new byte[encryptedData.length - GCM_IV_LENGTH];
        System.arraycopy(encryptedData, GCM_IV_LENGTH, ciphertext, 0, ciphertext.length);
        
        Cipher cipher = Cipher.getInstance(TRANSFORMATION);
        GCMParameterSpec parameterSpec = new GCMParameterSpec(GCM_TAG_LENGTH, iv);
        cipher.init(Cipher.DECRYPT_MODE, key, parameterSpec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext, StandardCharsets.UTF_8);
    }
}
```

### Secure Random Number Generation
```java
import java.security.SecureRandom;

public class SecureRandomGenerator {
    
    // ❌ NEVER use Math.random() for security
    // ❌ NEVER use java.util.Random for security
    
    // ✅ Always use SecureRandom
    private static final SecureRandom secureRandom = new SecureRandom();
    
    public String generateSecureToken(int length) {
        byte[] randomBytes = new byte[length];
        secureRandom.nextBytes(randomBytes);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes);
    }
    
    public String generateSessionId() {
        return generateSecureToken(32); // 256 bits
    }
    
    public String generateResetToken() {
        return generateSecureToken(48); // 384 bits
    }
}
```

### Hashing and Signatures
```java
import java.security.*;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

public class HashingService {
    
    // SHA-256 hashing
    public String hashSHA256(String input) throws NoSuchAlgorithmException {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        byte[] hash = digest.digest(input.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hash);
    }
    
    // HMAC for message authentication
    public String generateHMAC(String data, String key) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        SecretKeySpec secretKeySpec = new SecretKeySpec(
            key.getBytes(StandardCharsets.UTF_8), "HmacSHA256");
        mac.init(secretKeySpec);
        byte[] hmac = mac.doFinal(data.getBytes(StandardCharsets.UTF_8));
        return Base64.getEncoder().encodeToString(hmac);
    }
    
    // Verify HMAC
    public boolean verifyHMAC(String data, String key, String expectedHmac) throws Exception {
        String calculatedHmac = generateHMAC(data, key);
        return MessageDigest.isEqual(
            calculatedHmac.getBytes(StandardCharsets.UTF_8),
            expectedHmac.getBytes(StandardCharsets.UTF_8)
        );
    }
}
```

### Sensitive Data Handling
```java
// Use char[] instead of String for passwords
public class SensitiveDataHandler {
    
    public boolean authenticateUser(String username, char[] password) {
        try {
            // Retrieve stored hash
            String storedHash = userRepository.getPasswordHash(username);
            
            // Convert char[] to String only when needed
            String passwordStr = new String(password);
            boolean isValid = passwordEncoder.matches(passwordStr, storedHash);
            
            // Clear sensitive data immediately
            Arrays.fill(password, '\0');
            passwordStr = null;
            
            return isValid;
        } finally {
            // Ensure cleanup in finally block
            if (password != null) {
                Arrays.fill(password, '\0');
            }
        }
    }
    
    // Mask sensitive data in logs
    public String maskCreditCard(String creditCard) {
        if (creditCard == null || creditCard.length() < 4) {
            return "****";
        }
        return "****-****-****-" + creditCard.substring(creditCard.length() - 4);
    }
}
```

---

## 4. Session Management & CSRF Protection

### Secure Session Configuration
```java
@Configuration
public class SessionConfig {
    
    @Bean
    public CookieSerializer cookieSerializer() {
        DefaultCookieSerializer serializer = new DefaultCookieSerializer();
        serializer.setCookieName("SESSIONID");
        serializer.setCookiePath("/");
        serializer.setUseHttpOnlyCookie(true);  // Prevent XSS
        serializer.setUseSecureCookie(true);    // HTTPS only
        serializer.setSameSite("Strict");        // CSRF protection
        serializer.setCookieMaxAge(3600);        // 1 hour
        return serializer;
    }
    
    @Bean
    public HttpSessionEventPublisher httpSessionEventPublisher() {
        return new HttpSessionEventPublisher();
    }
}
```

### CSRF Protection
```java
@Configuration
public class CsrfConfig {
    
    @Bean
    public CsrfTokenRepository csrfTokenRepository() {
        CookieCsrfTokenRepository repository = CookieCsrfTokenRepository.withHttpOnlyFalse();
        repository.setCookieName("XSRF-TOKEN");
        repository.setHeaderName("X-XSRF-TOKEN");
        return repository;
    }
}

// In controller, include CSRF token in response
@GetController
public class PageController {
    
    @GetMapping("/form")
    public String showForm(Model model, CsrfToken csrfToken) {
        model.addAttribute("_csrf", csrfToken);
        return "form";
    }
}
```

---

## 5. Secure Communication & APIs

### TLS/SSL Configuration
```yaml
# application.yml
server:
  port: 8443
  ssl:
    enabled: true
    key-store: classpath:keystore.p12
    key-store-password: ${KEYSTORE_PASSWORD}
    key-store-type: PKCS12
    key-alias: tomcat
    protocol: TLS
    enabled-protocols: TLSv1.3,TLSv1.2
    ciphers: 
      - TLS_AES_128_GCM_SHA256
      - TLS_AES_256_GCM_SHA384
      - TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256
      - TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384
```

### REST API Security
```java
@RestController
@RequestMapping("/api/v1")
public class SecureApiController {
    
    // Rate limiting
    @RateLimiter(name = "apiRateLimiter", fallbackMethod = "rateLimitFallback")
    @GetMapping("/data")
    public ResponseEntity<DataDTO> getData(@RequestHeader("X-API-Key") String apiKey) {
        // Validate API key
        if (!apiKeyService.isValid(apiKey)) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).build();
        }
        
        return ResponseEntity.ok(dataService.getData());
    }
    
    public ResponseEntity<String> rateLimitFallback(Exception e) {
        return ResponseEntity.status(HttpStatus.TOO_MANY_REQUESTS)
            .body("Rate limit exceeded. Please try again later.");
    }
    
    // Input validation for API
    @PostMapping("/resource")
    public ResponseEntity<ResourceDTO> createResource(
            @Valid @RequestBody ResourceCreateDTO dto,
            BindingResult result) {
        
        if (result.hasErrors()) {
            Map<String, String> errors = new HashMap<>();
            result.getFieldErrors().forEach(error -> 
                errors.put(error.getField(), error.getDefaultMessage())
            );
            return ResponseEntity.badRequest().body(errors);
        }
        
        return ResponseEntity.status(HttpStatus.CREATED)
            .body(resourceService.create(dto));
    }
}
```

### API Security Headers
```java
@Configuration
public class WebSecurityConfig {
    
    @Bean
    public FilterRegistrationBean<SecurityHeadersFilter> securityHeadersFilter() {
        FilterRegistrationBean<SecurityHeadersFilter> registrationBean = new FilterRegistrationBean<>();
        registrationBean.setFilter(new SecurityHeadersFilter());
        registrationBean.addUrlPatterns("/*");
        return registrationBean;
    }
}

public class SecurityHeadersFilter implements Filter {
    
    @Override
    public void doFilter(ServletRequest request, ServletResponse response, FilterChain chain)
            throws IOException, ServletException {
        
        HttpServletResponse httpResponse = (HttpServletResponse) response;
        
        // Security headers
        httpResponse.setHeader("X-Content-Type-Options", "nosniff");
        httpResponse.setHeader("X-Frame-Options", "DENY");
        httpResponse.setHeader("X-XSS-Protection", "1; mode=block");
        httpResponse.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
        httpResponse.setHeader("Content-Security-Policy", 
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline';");
        httpResponse.setHeader("Referrer-Policy", "strict-origin-when-cross-origin");
        httpResponse.setHeader("Permissions-Policy", 
            "geolocation=(), microphone=(), camera=()");
        
        // Remove server information
        httpResponse.setHeader("Server", "");
        
        chain.doFilter(request, response);
    }
}
```

---

## 6. Error Handling & Logging (OWASP A09)

### Secure Error Handling
```java
@RestControllerAdvice
public class GlobalExceptionHandler {
    
    private static final Logger logger = LoggerFactory.getLogger(GlobalExceptionHandler.class);
    
    @ExceptionHandler(Exception.class)
    public ResponseEntity<ErrorResponse> handleGenericException(Exception ex, WebRequest request) {
        // Log detailed error (server-side only)
        logger.error("Unexpected error occurred", ex);
        
        // Return generic error to client (don't expose internal details)
        ErrorResponse errorResponse = new ErrorResponse(
            HttpStatus.INTERNAL_SERVER_ERROR.value(),
            "An error occurred processing your request",
            LocalDateTime.now()
        );
        
        return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(errorResponse);
    }
    
    @ExceptionHandler(AccessDeniedException.class)
    public ResponseEntity<ErrorResponse> handleAccessDenied(AccessDeniedException ex) {
        // Don't reveal why access was denied
        logger.warn("Access denied: {}", ex.getMessage());
        
        ErrorResponse errorResponse = new ErrorResponse(
            HttpStatus.FORBIDDEN.value(),
            "Access denied",
            LocalDateTime.now()
        );
        
        return ResponseEntity.status(HttpStatus.FORBIDDEN).body(errorResponse);
    }
    
    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ValidationErrorResponse> handleValidationException(
            MethodArgumentNotValidException ex) {
        
        Map<String, String> errors = new HashMap<>();
        ex.getBindingResult().getFieldErrors().forEach(error ->
            errors.put(error.getField(), error.getDefaultMessage())
        );
        
        ValidationErrorResponse response = new ValidationErrorResponse(
            HttpStatus.BAD_REQUEST.value(),
            "Validation failed",
            errors,
            LocalDateTime.now()
        );
        
        return ResponseEntity.badRequest().body(response);
    }
}
```

### Secure Logging Practices
```java
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.slf4j.MDC;

@Service
public class AuditLogService {
    
    private static final Logger auditLogger = LoggerFactory.getLogger("AUDIT");
    private static final Logger securityLogger = LoggerFactory.getLogger("SECURITY");
    
    public void logSecurityEvent(String event, String username, String ipAddress, boolean success) {
        try {
            // Use MDC for structured logging
            MDC.put("event", event);
            MDC.put("username", maskUsername(username));
            MDC.put("ipAddress", ipAddress);
            MDC.put("success", String.valueOf(success));
            MDC.put("timestamp", Instant.now().toString());
            
            if (success) {
                securityLogger.info("Security event: {}", event);
            } else {
                securityLogger.warn("Security event failed: {}", event);
            }
        } finally {
            MDC.clear();
        }
    }
    
    public void logDataAccess(String username, String resource, String action) {
        // Never log sensitive data
        auditLogger.info("User {} performed {} on resource {}", 
            maskUsername(username), action, resource);
    }
    
    // Mask sensitive information in logs
    private String maskUsername(String username) {
        if (username == null || username.length() <= 2) {
            return "***";
        }
        return username.substring(0, 2) + "***";
    }
    
    // Never log these
    public void doNotLog(String password, String creditCard, String ssn) {
        // ❌ NEVER DO THIS
        // logger.info("Password: {}", password);
        // logger.info("Credit Card: {}", creditCard);
        
        // ✅ Use audit trail without sensitive data
        auditLogger.info("Sensitive data operation performed");
    }
}
```

### Logback Configuration (logback-spring.xml)
```xml
<configuration>
    <appender name="CONSOLE" class="ch.qos.logback.core.ConsoleAppender">
        <encoder>
            <pattern>%d{ISO8601} [%thread] %-5level %logger{36} - %msg%n</pattern>
        </encoder>
    </appender>
    
    <appender name="SECURITY_FILE" class="ch.qos.logback.core.rolling.RollingFileAppender">
        <file>logs/security.log</file>
        <rollingPolicy class="ch.qos.logback.core.rolling.TimeBasedRollingPolicy">
            <fileNamePattern>logs/security-%d{yyyy-MM-dd}.log</fileNamePattern>
            <maxHistory>90</maxHistory>
            <totalSizeCap>10GB</totalSizeCap>
        </rollingPolicy>
        <encoder>
            <pattern>%d{ISO8601} [%thread] %-5level %logger{36} - %msg%n</pattern>
        </encoder>
    </appender>
    
    <logger name="SECURITY" level="INFO" additivity="false">
        <appender-ref ref="SECURITY_FILE"/>
    </logger>
    
    <logger name="AUDIT" level="INFO" additivity="false">
        <appender-ref ref="SECURITY_FILE"/>
    </logger>
    
    <root level="INFO">
        <appender-ref ref="CONSOLE"/>
    </root>
</configuration>
```

---

## 7. Dependency Management & Configuration (OWASP A05, A06)

### Secure Dependencies
```xml
<!-- pom.xml -->
<project>
    <!-- Dependency vulnerability scanning -->
    <build>
        <plugins>
            <plugin>
                <groupId>org.owasp</groupId>
                <artifactId>dependency-check-maven</artifactId>
                <version>8.4.0</version>
                <executions>
                    <execution>
                        <goals>
                            <goal>check</goal>
                        </goals>
                    </execution>
                </executions>
            </plugin>
        </plugins>
    </build>
    
    <!-- Use latest stable versions -->
    <dependencies>
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-security</artifactId>
            <!-- Always use specific versions, not RELEASE or LATEST -->
            <version>3.2.0</version>
        </dependency>
        
        <!-- Input validation -->
        <dependency>
            <groupId>org.springframework.boot</groupId>
            <artifactId>spring-boot-starter-validation</artifactId>
        </dependency>
        
        <!-- OWASP Java Encoder for output encoding -->
        <dependency>
            <groupId>org.owasp.encoder</groupId>
            <artifactId>encoder</artifactId>
            <version>1.2.3</version>
        </dependency>
        
        <!-- Security headers -->
        <dependency>
            <groupId>org.springframework.security</groupId>
            <artifactId>spring-security-web</artifactId>
        </dependency>
    </dependencies>
</project>
```

### Secure Application Configuration
```yaml
# application.yml
spring:
  application:
    name: secure-app
  
  # Security configuration
  security:
    require-ssl: true
  
  # Database configuration
  datasource:
    url: ${DATABASE_URL}  # Never hardcode
    username: ${DATABASE_USERNAME}
    password: ${DATABASE_PASSWORD}
    hikari:
      maximum-pool-size: 10
      connection-timeout: 30000
      idle-timeout: 600000
      max-lifetime: 1800000
  
  jpa:
    show-sql: false  # Disable in production
    properties:
      hibernate:
        format_sql: false
        use_sql_comments: false
  
  # Session configuration
  session:
    timeout: 30m
    cookie:
      http-only: true
      secure: true
      same-site: strict
  
  # Actuator security
  management:
    endpoints:
      web:
        exposure:
          include: health,info,metrics
        base-path: /actuator
    endpoint:
      health:
        show-details: when-authorized
  
  # File upload limits
  servlet:
    multipart:
      max-file-size: 10MB
      max-request-size: 10MB
  
# Server configuration
server:
  error:
    include-message: never
    include-binding-errors: never
    include-stacktrace: never
    include-exception: false
  
  # Compression
  compression:
    enabled: true
  
  # Timeout
  tomcat:
    connection-timeout: 20000

# Logging
logging:
  level:
    root: INFO
    org.springframework.security: INFO
    com.yourapp: DEBUG
  file:
    name: logs/application.log
  pattern:
    console: "%d{ISO8601} [%thread] %-5level %logger{36} - %msg%n"
```

### Environment Variable Management
```java
@Configuration
@ConfigurationProperties(prefix = "app")
public class AppConfig {
    
    // Never hardcode secrets
    @Value("${jwt.secret:#{null}}")
    private String jwtSecret;
    
    @Value("${encryption.key:#{null}}")
    private String encryptionKey;
    
    @PostConstruct
    public void validateConfiguration() {
        if (jwtSecret == null || jwtSecret.isEmpty()) {
            throw new IllegalStateException("JWT secret must be configured");
        }
        if (encryptionKey == null || encryptionKey.isEmpty()) {
            throw new IllegalStateException("Encryption key must be configured");
        }
        
        // Validate key strength
        if (jwtSecret.length() < 32) {
            throw new IllegalStateException("JWT secret must be at least 32 characters");
        }
    }
}
```

---

## 8. File Upload Security

### Secure File Upload
```java
@RestController
@RequestMapping("/api/upload")
public class FileUploadController {
    
    private static final List<String> ALLOWED_EXTENSIONS = 
        Arrays.asList("jpg", "jpeg", "png", "pdf", "doc", "docx");
    private static final long MAX_FILE_SIZE = 10 * 1024 * 1024; // 10MB
    private static final String UPLOAD_DIR = "/secure/uploads";
    
    @PostMapping
    public ResponseEntity<UploadResponse> uploadFile(
            @RequestParam("file") MultipartFile file) {
        
        try {
            // Validate file is not empty
            if (file.isEmpty()) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("File is empty"));
            }
            
            // Validate file size
            if (file.getSize() > MAX_FILE_SIZE) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("File size exceeds limit"));
            }
            
            // Validate file extension
            String originalFilename = file.getOriginalFilename();
            String extension = getFileExtension(originalFilename);
            if (!ALLOWED_EXTENSIONS.contains(extension.toLowerCase())) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("File type not allowed"));
            }
            
            // Validate MIME type (don't trust client)
            String contentType = file.getContentType();
            if (!isValidMimeType(contentType)) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("Invalid file type"));
            }
            
            // Scan for malware (implement with ClamAV or similar)
            if (!antivirusService.scan(file.getBytes())) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("File failed security scan"));
            }
            
            // Generate secure filename (never use original filename directly)
            String secureFilename = generateSecureFilename(extension);
            
            // Save file securely
            Path uploadPath = Paths.get(UPLOAD_DIR).toAbsolutePath().normalize();
            Files.createDirectories(uploadPath);
            
            Path targetPath = uploadPath.resolve(secureFilename);
            
            // Verify path is within upload directory (prevent path traversal)
            if (!targetPath.normalize().startsWith(uploadPath)) {
                return ResponseEntity.badRequest()
                    .body(new UploadResponse("Invalid file path"));
            }
            
            // Copy file with restricted permissions
            Files.copy(file.getInputStream(), targetPath, StandardCopyOption.REPLACE_EXISTING);
            
            // Set file permissions (read-only for application)
            Set<PosixFilePermission> perms = PosixFilePermissions.fromString("r--r-----");
            Files.setPosixFilePermissions(targetPath, perms);
            
            return ResponseEntity.ok(new UploadResponse("File uploaded successfully", secureFilename));
            
        } catch (IOException e) {
            logger.error("Error uploading file", e);
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR)
                .body(new UploadResponse("Error uploading file"));
        }
    }
    
    private String generateSecureFilename(String extension) {
        return UUID.randomUUID().toString() + "." + extension;
    }
    
    private String getFileExtension(String filename) {
        int lastDot = filename.lastIndexOf('.');
        return (lastDot == -1) ? "" : filename.substring(lastDot + 1);
    }
    
    private boolean isValidMimeType(String mimeType) {
        List<String> allowedMimeTypes = Arrays.asList(
            "image/jpeg", "image/png", "application/pdf",
            "application/msword", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        return allowedMimeTypes.contains(mimeType);
    }
}
```

---

## 9. Secure Deserialization (OWASP A08, CWE-502)

### Prevent Deserialization Attacks
```java
// ❌ NEVER deserialize untrusted data with default ObjectInputStream
public class InsecureDeserialization {
    public Object deserialize(byte[] data) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data));
        return ois.readObject(); // VULNERABLE!
    }
}

// ✅ Use safe alternatives
@Service
public class SecureSerializationService {
    
    private final ObjectMapper objectMapper;
    
    public SecureSerializationService() {
        this.objectMapper = new ObjectMapper();
        
        // Configure ObjectMapper securely
        objectMapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL, 
            JsonTypeInfo.As.PROPERTY);
        
        // Disable dangerous features
        objectMapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
    }
    
    // Use JSON instead of Java serialization
    public <T> T deserializeJson(String json, Class<T> clazz) throws JsonProcessingException {
        return objectMapper.readValue(json, clazz);
    }
    
    public String serializeJson(Object object) throws JsonProcessingException {
        return objectMapper.writeValueAsString(object);
    }
    
    // If you must use Java serialization, validate classes
    public Object deserializeWithValidation(byte[] data, List<Class<?>> allowedClasses) 
            throws Exception {
        ObjectInputStream ois = new ObjectInputStream(new ByteArrayInputStream(data)) {
            @Override
            protected Class<?> resolveClass(ObjectStreamClass desc) 
                    throws IOException, ClassNotFoundException {
                String className = desc.getName();
                
                // Whitelist allowed classes
                boolean isAllowed = allowedClasses.stream()
                    .anyMatch(clazz -> clazz.getName().equals(className));
                
                if (!isAllowed) {
                    throw new InvalidClassException("Unauthorized deserialization attempt", className);
                }
                
                return super.resolveClass(desc);
            }
        };
        
        return ois.readObject();
    }
}
```

---

## 10. Database Security

### Prevent SQL Injection with JPA
```java
@Repository
public interface UserRepository extends JpaRepository<User, Long> {
    
    // ✅ Safe: Uses parameterized query
    @Query("SELECT u FROM User u WHERE u.email = :email")
    Optional<User> findByEmail(@Param("email") String email);
    
    // ✅ Safe: Method name query
    Optional<User> findByUsername(String username);
    
    // ✅ Safe: Criteria API
    default List<User> findByCustomCriteria(String searchTerm) {
        CriteriaBuilder cb = entityManager.getCriteriaBuilder();
        CriteriaQuery<User> cq = cb.createQuery(User.class);
        Root<User> user = cq.from(User.class);
        cq.where(cb.equal(user.get("username"), searchTerm));
        return entityManager.createQuery(cq).getResultList();
    }
}
```

### Database Connection Security
```java
@Configuration
public class DatabaseConfig {
    
    @Bean
    public DataSource dataSource() {
        HikariConfig config = new HikariConfig();
        config.setJdbcUrl(System.getenv("DATABASE_URL"));
        config.setUsername(System.getenv("DATABASE_USERNAME"));
        config.setPassword(System.getenv("DATABASE_PASSWORD"));
        
        // Connection pool settings
        config.setMaximumPoolSize(10);
        config.setMinimumIdle(5);
        config.setConnectionTimeout(30000);
        config.setIdleTimeout(600000);
        config.setMaxLifetime(1800000);
        
        // Security settings
        config.addDataSourceProperty("ssl", "true");
        config.addDataSourceProperty("sslmode", "require");
        config.addDataSourceProperty("sslrootcert", "/path/to/ca-cert.pem");
        
        // Connection validation
        config.setConnectionTestQuery("SELECT 1");
        config.setValidationTimeout(3000);
        
        return new HikariDataSource(config);
    }
}
```

---

## Security Testing

### Unit Testing Security
```java
@SpringBootTest
@AutoConfigureMockMvc
public class SecurityTest {
    
    @Autowired
    private MockMvc mockMvc;
    
    @Test
    @WithMockUser(roles = "USER")
    public void testAuthorizedAccess() throws Exception {
        mockMvc.perform(get("/api/user/profile"))
            .andExpect(status().isOk());
    }
    
    @Test
    public void testUnauthorizedAccess() throws Exception {
        mockMvc.perform(get("/api/admin/users"))
            .andExpect(status().isUnauthorized());
    }
    
    @Test
    public void testSQLInjection() throws Exception {
        String maliciousInput = "' OR '1'='1";
        
        mockMvc.perform(get("/api/user")
                .param("username", maliciousInput))
            .andExpect(status().isNotFound()); // Should not find anything
    }
    
    @Test
    public void testXSSPrevention() throws Exception {
        String xssPayload = "<script>alert('XSS')</script>";
        
        mockMvc.perform(post("/api/comment")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{\"text\":\"" + xssPayload + "\"}"))
            .andExpect(status().isBadRequest()); // Should be rejected
    }
    
    @Test
    public void testCSRFProtection() throws Exception {
        mockMvc.perform(post("/api/user")
                .contentType(MediaType.APPLICATION_JSON)
                .content("{}"))
            .andExpect(status().isForbidden()); // CSRF token missing
    }
}
```

---

## Security Checklist

### Pre-Deployment Security Checklist

- [ ] All dependencies updated to latest secure versions
- [ ] OWASP Dependency Check passes without HIGH/CRITICAL vulnerabilities
- [ ] No hardcoded secrets or credentials in code
- [ ] Input validation implemented for all user inputs
- [ ] Output encoding implemented for all user-generated content
- [ ] SQL injection prevention (parameterized queries) implemented
- [ ] Authentication and authorization properly configured
- [ ] Password hashing with BCrypt/Argon2 (not MD5/SHA1)
- [ ] Session management configured securely
- [ ] CSRF protection enabled
- [ ] Security headers configured
- [ ] HTTPS/TLS enforced
- [ ] Error messages don't expose sensitive information
- [ ] Logging doesn't include sensitive data
- [ ] File upload validation and scanning implemented
- [ ] Rate limiting configured
- [ ] Database connections secured (SSL, limited privileges)
- [ ] API authentication (JWT/OAuth) properly implemented
- [ ] Security tests passing
- [ ] Code review completed with security focus
- [ ] Penetration testing performed

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Java Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Java_Security_Cheat_Sheet.html)
- [Spring Security Documentation](https://docs.spring.io/spring-security/reference/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)
- [ISO/IEC 27034 Application Security](https://www.iso.org/standard/44378.html)

---

**Version**: 1.0  
**Last Updated**: November 17, 2025  
**Review Frequency**: Quarterly

