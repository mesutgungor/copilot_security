# AI Code Generator - PHP & Symfony Framework Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure PHP and Symfony Framework application development following OWASP Top 10, SANS Top 25, ISO 27034, and industry best practices.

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

---

## 1. Input Validation & Injection Prevention

### SQL Injection Prevention (OWASP A03, CWE-89)

#### ❌ NEVER DO THIS
```php
<?php
// VULNERABLE to SQL Injection
public function getUserByUsername($username)
{
    $sql = "SELECT * FROM users WHERE username = '$username'";
    return $this->db->query($sql);
}
```

#### ✅ USE PARAMETERIZED QUERIES
```php
<?php
namespace App\Repository;

use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;
use App\Entity\User;

class UserRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, User::class);
    }
    
    // ✅ Safe: Using Doctrine ORM (recommended)
    public function findByUsername(string $username): ?User
    {
        return $this->findOneBy(['username' => $username]);
    }
    
    // ✅ Safe: Using DQL with parameters
    public function findByEmail(string $email): ?User
    {
        $query = $this->createQueryBuilder('u')
            ->where('u.email = :email')
            ->setParameter('email', $email)
            ->getQuery();
            
        return $query->getOneOrNullResult();
    }
    
    // ✅ Safe: Using native SQL with parameters
    public function findActiveUsers(int $limit): array
    {
        $conn = $this->getEntityManager()->getConnection();
        
        $sql = 'SELECT * FROM users WHERE active = :active LIMIT :limit';
        $stmt = $conn->prepare($sql);
        $stmt->bindValue('active', true, \PDO::PARAM_BOOL);
        $stmt->bindValue('limit', $limit, \PDO::PARAM_INT);
        
        return $stmt->executeQuery()->fetchAllAssociative();
    }
    
    // ✅ Safe: Query Builder with proper escaping
    public function searchUsers(string $searchTerm): array
    {
        return $this->createQueryBuilder('u')
            ->where('u.username LIKE :search OR u.email LIKE :search')
            ->setParameter('search', '%' . $searchTerm . '%')
            ->getQuery()
            ->getResult();
    }
}
```

### Cross-Site Scripting (XSS) Prevention (OWASP A03, CWE-79)

#### Input Validation
```php
<?php
namespace App\Validator;

use Symfony\Component\Validator\Constraints as Assert;

class UserDTO
{
    #[Assert\NotBlank(message: 'Username is required')]
    #[Assert\Length(
        min: 3,
        max: 50,
        minMessage: 'Username must be at least {{ limit }} characters',
        maxMessage: 'Username cannot be longer than {{ limit }} characters'
    )]
    #[Assert\Regex(
        pattern: '/^[a-zA-Z0-9_-]+$/',
        message: 'Username can only contain letters, numbers, underscores and hyphens'
    )]
    private string $username;
    
    #[Assert\NotBlank]
    #[Assert\Email(message: 'The email {{ value }} is not a valid email')]
    private string $email;
    
    #[Assert\NotBlank]
    #[Assert\Length(min: 8, max: 100)]
    #[Assert\Regex(
        pattern: '/^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&])[A-Za-z\d@$!%*?&]+$/',
        message: 'Password must contain uppercase, lowercase, number and special character'
    )]
    private string $password;
    
    #[Assert\Length(max: 500)]
    private ?string $bio = null;
}

// In Controller
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Validator\Validator\ValidatorInterface;

class UserController extends AbstractController
{
    #[Route('/user', methods: ['POST'])]
    public function createUser(Request $request, ValidatorInterface $validator): Response
    {
        $data = json_decode($request->getContent(), true);
        
        $userDTO = new UserDTO();
        $userDTO->username = $data['username'] ?? '';
        $userDTO->email = $data['email'] ?? '';
        $userDTO->password = $data['password'] ?? '';
        
        $errors = $validator->validate($userDTO);
        
        if (count($errors) > 0) {
            return $this->json(['errors' => (string) $errors], 400);
        }
        
        // Process validated data
        return $this->json(['status' => 'success']);
    }
}
```

#### Output Encoding (Twig Auto-Escapes by Default)
```php
<?php
// Twig templates auto-escape by default
// template.html.twig
```
```twig
{# Automatic HTML escaping (default) #}
<p>{{ userContent }}</p>

{# Explicitly escape for HTML #}
<p>{{ userContent|e('html') }}</p>

{# JavaScript context #}
<script>
    var username = {{ username|json_encode|raw }};
</script>

{# URL context #}
<a href="{{ path('user_profile', {'id': userId|url_encode}) }}">Profile</a>

{# CSS context #}
<div style="color: {{ userColor|e('css') }}"></div>

{# Raw output (use with extreme caution) #}
{{ trustedHtml|raw }}
```

```php
<?php
// Manual escaping in PHP
namespace App\Service;

class SecurityService
{
    // HTML Context
    public function escapeHtml(string $data): string
    {
        return htmlspecialchars($data, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
    
    // JavaScript Context
    public function escapeJs(string $data): string
    {
        return json_encode($data, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
    }
    
    // URL Context
    public function escapeUrl(string $data): string
    {
        return urlencode($data);
    }
    
    // Attribute Context
    public function escapeAttribute(string $data): string
    {
        return htmlspecialchars($data, ENT_QUOTES | ENT_HTML5, 'UTF-8');
    }
}
```

### Command Injection Prevention (CWE-78)

#### ❌ NEVER DO THIS
```php
<?php
// VULNERABLE to command injection
public function processFile($filename)
{
    exec("cat " . $filename);
    system("rm " . $filename);
}
```

#### ✅ SAFE APPROACHES
```php
<?php
namespace App\Service;

use Symfony\Component\Process\Process;
use Symfony\Component\Process\Exception\ProcessFailedException;

class FileService
{
    private string $baseDirectory = '/app/secure/uploads';
    
    // Use PHP functions instead of system commands
    public function readFile(string $filename): string
    {
        $safePath = $this->getSafePath($filename);
        
        if (!file_exists($safePath)) {
            throw new \RuntimeException('File not found');
        }
        
        return file_get_contents($safePath);
    }
    
    public function deleteFile(string $filename): void
    {
        $safePath = $this->getSafePath($filename);
        
        if (file_exists($safePath)) {
            unlink($safePath);
        }
    }
    
    // If you must use system commands, use Symfony Process
    public function executeCommandSafely(array $command): string
    {
        // Whitelist allowed commands
        $allowedCommands = ['convert', 'ffmpeg', 'zip'];
        
        if (!in_array($command[0], $allowedCommands, true)) {
            throw new \SecurityException('Command not allowed');
        }
        
        $process = new Process($command);
        $process->setTimeout(30);
        $process->run();
        
        if (!$process->isSuccessful()) {
            throw new ProcessFailedException($process);
        }
        
        return $process->getOutput();
    }
    
    private function getSafePath(string $filename): string
    {
        // Validate filename
        if (!preg_match('/^[a-zA-Z0-9_.-]+$/', $filename)) {
            throw new \InvalidArgumentException('Invalid filename');
        }
        
        // Prevent path traversal
        $realBase = realpath($this->baseDirectory);
        $realPath = realpath($this->baseDirectory . '/' . $filename);
        
        if ($realPath === false || !str_starts_with($realPath, $realBase)) {
            throw new \SecurityException('Path traversal attempt detected');
        }
        
        return $realPath;
    }
}
```

### Path Traversal Prevention (CWE-22)
```php
<?php
namespace App\Service;

use Symfony\Component\HttpFoundation\File\Exception\FileException;

class SecureFileService
{
    private string $uploadDir;
    
    public function __construct(string $uploadDir)
    {
        $this->uploadDir = realpath($uploadDir);
    }
    
    public function getFile(string $filename): \SplFileInfo
    {
        // Remove any directory separators
        $sanitized = preg_replace('/[^a-zA-Z0-9._-]/', '', $filename);
        
        if (empty($sanitized)) {
            throw new \InvalidArgumentException('Invalid filename');
        }
        
        $filepath = $this->uploadDir . DIRECTORY_SEPARATOR . $sanitized;
        $realPath = realpath($filepath);
        
        // Ensure the file is within the allowed directory
        if ($realPath === false || !str_starts_with($realPath, $this->uploadDir)) {
            throw new FileException('Invalid file path');
        }
        
        if (!file_exists($realPath)) {
            throw new FileException('File not found');
        }
        
        return new \SplFileInfo($realPath);
    }
}
```

### XML External Entity (XXE) Prevention (CWE-611)
```php
<?php
namespace App\Service;

class XmlParser
{
    public function parseXmlSecurely(string $xmlContent): \DOMDocument
    {
        // Disable external entity loading
        $previousValue = libxml_disable_entity_loader(true);
        
        // Disable network access
        libxml_set_external_entity_loader(function () {
            return null;
        });
        
        try {
            $dom = new \DOMDocument();
            
            // Prevent XXE attacks
            $dom->resolveExternals = false;
            $dom->substituteEntities = false;
            
            // Use LIBXML_NONET to disable network access
            $dom->loadXML($xmlContent, LIBXML_NONET | LIBXML_NOENT | LIBXML_DTDLOAD | LIBXML_DTDATTR);
            
            return $dom;
        } finally {
            libxml_disable_entity_loader($previousValue);
        }
    }
    
    // Using SimpleXML
    public function parseSimpleXmlSecurely(string $xmlContent): \SimpleXMLElement
    {
        libxml_disable_entity_loader(true);
        
        return simplexml_load_string(
            $xmlContent,
            'SimpleXMLElement',
            LIBXML_NONET | LIBXML_NOCDATA
        );
    }
}
```

---

## 2. Authentication & Authorization

### Symfony Security Configuration

#### config/packages/security.yaml
```yaml
security:
    # Password hashing
    password_hashers:
        Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface:
            algorithm: 'auto'  # Uses bcrypt, recommended
            cost: 12  # Higher is more secure but slower
    
    # User providers
    providers:
        app_user_provider:
            entity:
                class: App\Entity\User
                property: email
    
    firewalls:
        dev:
            pattern: ^/(_(profiler|wdt)|css|images|js)/
            security: false
        
        main:
            lazy: true
            provider: app_user_provider
            
            # JWT Authentication
            jwt: ~
            
            # Form login
            form_login:
                login_path: app_login
                check_path: app_login
                enable_csrf: true
                default_target_path: app_dashboard
            
            # Logout
            logout:
                path: app_logout
                target: app_login
                invalidate_session: true
                
            # Remember me
            remember_me:
                secret: '%kernel.secret%'
                lifetime: 604800  # 1 week
                path: /
                secure: true
                httponly: true
                samesite: strict
            
            # Session fixation protection
            session:
                fixation_strategy: migrate
    
    # Access control
    access_control:
        - { path: ^/admin, roles: ROLE_ADMIN }
        - { path: ^/api, roles: ROLE_USER }
        - { path: ^/login, roles: PUBLIC_ACCESS }
        - { path: ^/register, roles: PUBLIC_ACCESS }
    
    # Role hierarchy
    role_hierarchy:
        ROLE_ADMIN: [ROLE_USER]
        ROLE_SUPER_ADMIN: [ROLE_ADMIN, ROLE_ALLOWED_TO_SWITCH]
```

#### User Entity with Security
```php
<?php
namespace App\Entity;

use Doctrine\ORM\Mapping as ORM;
use Symfony\Component\Security\Core\User\PasswordAuthenticatedUserInterface;
use Symfony\Component\Security\Core\User\UserInterface;
use Symfony\Component\Validator\Constraints as Assert;

#[ORM\Entity(repositoryClass: UserRepository::class)]
#[ORM\Table(name: 'users')]
class User implements UserInterface, PasswordAuthenticatedUserInterface
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    private ?int $id = null;

    #[ORM\Column(length: 180, unique: true)]
    #[Assert\NotBlank]
    #[Assert\Email]
    private string $email;

    #[ORM\Column]
    private array $roles = [];

    #[ORM\Column]
    private string $password;
    
    #[ORM\Column]
    private bool $isActive = true;
    
    #[ORM\Column]
    private int $loginAttempts = 0;
    
    #[ORM\Column(nullable: true)]
    private ?\DateTimeImmutable $lockedUntil = null;

    public function getUserIdentifier(): string
    {
        return $this->email;
    }

    public function getRoles(): array
    {
        $roles = $this->roles;
        $roles[] = 'ROLE_USER';
        return array_unique($roles);
    }

    public function getPassword(): string
    {
        return $this->password;
    }

    public function eraseCredentials(): void
    {
        // Clear sensitive data if needed
    }
    
    public function isAccountLocked(): bool
    {
        return $this->lockedUntil !== null && $this->lockedUntil > new \DateTimeImmutable();
    }
}
```

#### Authentication Service
```php
<?php
namespace App\Service;

use App\Entity\User;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\PasswordHasher\Hasher\UserPasswordHasherInterface;
use Symfony\Component\Security\Core\Exception\CustomUserMessageAuthenticationException;

class AuthenticationService
{
    private const MAX_LOGIN_ATTEMPTS = 5;
    private const LOCKOUT_DURATION = 1800; // 30 minutes
    
    public function __construct(
        private UserPasswordHasherInterface $passwordHasher,
        private EntityManagerInterface $entityManager
    ) {}
    
    public function hashPassword(User $user, string $plainPassword): string
    {
        $this->validatePassword($plainPassword);
        return $this->passwordHasher->hashPassword($user, $plainPassword);
    }
    
    public function verifyPassword(User $user, string $plainPassword): bool
    {
        return $this->passwordHasher->isPasswordValid($user, $plainPassword);
    }
    
    private function validatePassword(string $password): void
    {
        if (strlen($password) < 12) {
            throw new \InvalidArgumentException('Password must be at least 12 characters');
        }
        
        if (!preg_match('/[A-Z]/', $password)) {
            throw new \InvalidArgumentException('Password must contain uppercase letter');
        }
        
        if (!preg_match('/[a-z]/', $password)) {
            throw new \InvalidArgumentException('Password must contain lowercase letter');
        }
        
        if (!preg_match('/[0-9]/', $password)) {
            throw new \InvalidArgumentException('Password must contain number');
        }
        
        if (!preg_match('/[^A-Za-z0-9]/', $password)) {
            throw new \InvalidArgumentException('Password must contain special character');
        }
    }
    
    public function handleLoginAttempt(User $user, bool $success): void
    {
        if ($success) {
            $user->setLoginAttempts(0);
            $user->setLockedUntil(null);
        } else {
            $attempts = $user->getLoginAttempts() + 1;
            $user->setLoginAttempts($attempts);
            
            if ($attempts >= self::MAX_LOGIN_ATTEMPTS) {
                $lockUntil = new \DateTimeImmutable('+' . self::LOCKOUT_DURATION . ' seconds');
                $user->setLockedUntil($lockUntil);
            }
        }
        
        $this->entityManager->flush();
    }
    
    public function checkAccountLocked(User $user): void
    {
        if ($user->isAccountLocked()) {
            throw new CustomUserMessageAuthenticationException(
                'Account is temporarily locked. Please try again later.'
            );
        }
    }
}
```

#### JWT Token Service
```php
<?php
namespace App\Service;

use Firebase\JWT\JWT;
use Firebase\JWT\Key;

class JwtService
{
    private string $secretKey;
    private int $tokenLifetime = 3600; // 1 hour
    
    public function __construct(string $jwtSecret)
    {
        $this->secretKey = $jwtSecret;
    }
    
    public function generateToken(array $payload): string
    {
        $issuedAt = time();
        $expire = $issuedAt + $this->tokenLifetime;
        
        $token = [
            'iat' => $issuedAt,
            'exp' => $expire,
            'iss' => 'your-app',
            'data' => $payload
        ];
        
        return JWT::encode($token, $this->secretKey, 'HS256');
    }
    
    public function validateToken(string $token): array
    {
        try {
            $decoded = JWT::decode($token, new Key($this->secretKey, 'HS256'));
            return (array) $decoded->data;
        } catch (\Exception $e) {
            throw new \UnexpectedValueException('Invalid token');
        }
    }
}
```

#### Voter for Fine-Grained Authorization
```php
<?php
namespace App\Security\Voter;

use App\Entity\Document;
use App\Entity\User;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Authorization\Voter\Voter;

class DocumentVoter extends Voter
{
    public const VIEW = 'view';
    public const EDIT = 'edit';
    public const DELETE = 'delete';
    
    protected function supports(string $attribute, mixed $subject): bool
    {
        return in_array($attribute, [self::VIEW, self::EDIT, self::DELETE])
            && $subject instanceof Document;
    }
    
    protected function voteOnAttribute(string $attribute, mixed $subject, TokenInterface $token): bool
    {
        $user = $token->getUser();
        
        if (!$user instanceof User) {
            return false;
        }
        
        /** @var Document $document */
        $document = $subject;
        
        // Admins can do anything
        if (in_array('ROLE_ADMIN', $user->getRoles())) {
            return true;
        }
        
        return match($attribute) {
            self::VIEW => $this->canView($document, $user),
            self::EDIT => $this->canEdit($document, $user),
            self::DELETE => $this->canDelete($document, $user),
            default => false,
        };
    }
    
    private function canView(Document $document, User $user): bool
    {
        return $document->getOwner() === $user || $document->isPublic();
    }
    
    private function canEdit(Document $document, User $user): bool
    {
        return $document->getOwner() === $user;
    }
    
    private function canDelete(Document $document, User $user): bool
    {
        return $document->getOwner() === $user;
    }
}

// Usage in controller
#[Route('/document/{id}/edit', methods: ['POST'])]
public function editDocument(Document $document): Response
{
    $this->denyAccessUnlessGranted('edit', $document);
    
    // Edit logic here
    return $this->json(['status' => 'success']);
}
```

---

## 3. Cryptography & Data Protection (OWASP A02)

### Secure Encryption
```php
<?php
namespace App\Service;

class EncryptionService
{
    private const CIPHER = 'aes-256-gcm';
    private const KEY_LENGTH = 32; // 256 bits
    
    private string $key;
    
    public function __construct(string $encryptionKey)
    {
        if (strlen($encryptionKey) !== self::KEY_LENGTH) {
            throw new \InvalidArgumentException('Encryption key must be 32 bytes');
        }
        $this->key = $encryptionKey;
    }
    
    public function encrypt(string $plaintext): string
    {
        $ivLength = openssl_cipher_iv_length(self::CIPHER);
        $iv = random_bytes($ivLength);
        $tag = '';
        
        $ciphertext = openssl_encrypt(
            $plaintext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag,
            '',
            16
        );
        
        if ($ciphertext === false) {
            throw new \RuntimeException('Encryption failed');
        }
        
        // Combine IV + Tag + Ciphertext
        return base64_encode($iv . $tag . $ciphertext);
    }
    
    public function decrypt(string $encryptedData): string
    {
        $data = base64_decode($encryptedData);
        
        $ivLength = openssl_cipher_iv_length(self::CIPHER);
        $iv = substr($data, 0, $ivLength);
        $tag = substr($data, $ivLength, 16);
        $ciphertext = substr($data, $ivLength + 16);
        
        $plaintext = openssl_decrypt(
            $ciphertext,
            self::CIPHER,
            $this->key,
            OPENSSL_RAW_DATA,
            $iv,
            $tag
        );
        
        if ($plaintext === false) {
            throw new \RuntimeException('Decryption failed');
        }
        
        return $plaintext;
    }
    
    public static function generateKey(): string
    {
        return random_bytes(self::KEY_LENGTH);
    }
}
```

### Secure Hashing
```php
<?php
namespace App\Service;

class HashingService
{
    public function hashSHA256(string $data): string
    {
        return hash('sha256', $data);
    }
    
    public function generateHMAC(string $data, string $key): string
    {
        return hash_hmac('sha256', $data, $key);
    }
    
    public function verifyHMAC(string $data, string $key, string $expectedHmac): bool
    {
        $calculatedHmac = $this->generateHMAC($data, $key);
        return hash_equals($calculatedHmac, $expectedHmac);
    }
    
    public function generateSecureToken(int $length = 32): string
    {
        return bin2hex(random_bytes($length));
    }
}
```

---

## 4. Session Management & CSRF Protection

### Session Configuration
```yaml
# config/packages/framework.yaml
framework:
    session:
        handler_id: null
        cookie_secure: true
        cookie_httponly: true
        cookie_samesite: strict
        gc_maxlifetime: 3600
        cookie_lifetime: 3600
        name: SECURE_SESSION_ID
```

### CSRF Protection (Enabled by Default in Forms)
```php
<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\Form\Extension\Core\Type\TextType;
use Symfony\Component\Form\Extension\Core\Type\SubmitType;

class FormController extends AbstractController
{
    #[Route('/form', methods: ['GET', 'POST'])]
    public function handleForm(Request $request): Response
    {
        $form = $this->createFormBuilder()
            ->add('name', TextType::class)
            ->add('save', SubmitType::class)
            ->getForm();
        
        $form->handleRequest($request);
        
        if ($form->isSubmitted() && $form->isValid()) {
            $data = $form->getData();
            // Process form
            
            return $this->redirectToRoute('success');
        }
        
        return $this->render('form.html.twig', [
            'form' => $form->createView(),
        ]);
    }
    
    // For API endpoints, validate CSRF token manually
    #[Route('/api/action', methods: ['POST'])]
    public function apiAction(Request $request, CsrfTokenManagerInterface $csrfTokenManager): Response
    {
        $token = $request->headers->get('X-CSRF-TOKEN');
        
        if (!$csrfTokenManager->isTokenValid(new CsrfToken('api_action', $token))) {
            throw new AccessDeniedHttpException('Invalid CSRF token');
        }
        
        // Process action
        return $this->json(['status' => 'success']);
    }
}
```

---

## 5. Secure Communication & HTTP Headers

### Security Headers Configuration
```php
<?php
namespace App\EventListener;

use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpKernel\Event\ResponseEvent;
use Symfony\Component\HttpKernel\KernelEvents;

#[AsEventListener(event: KernelEvents::RESPONSE)]
class SecurityHeadersListener
{
    public function onKernelResponse(ResponseEvent $event): void
    {
        if (!$event->isMainRequest()) {
            return;
        }
        
        $response = $event->getResponse();
        
        // Security headers
        $response->headers->set('X-Content-Type-Options', 'nosniff');
        $response->headers->set('X-Frame-Options', 'DENY');
        $response->headers->set('X-XSS-Protection', '1; mode=block');
        $response->headers->set('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
        $response->headers->set('Referrer-Policy', 'strict-origin-when-cross-origin');
        $response->headers->set('Permissions-Policy', 'geolocation=(), microphone=(), camera=()');
        
        // Content Security Policy
        $response->headers->set('Content-Security-Policy', 
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';"
        );
        
        // Remove server header
        $response->headers->remove('X-Powered-By');
        $response->headers->set('Server', '');
    }
}
```

### TLS/SSL Configuration
```yaml
# config/packages/framework.yaml
framework:
    http_client:
        default_options:
            verify_peer: true
            verify_host: true
```

---

## 6. Error Handling & Logging (OWASP A09)

### Custom Error Handler
```php
<?php
namespace App\EventListener;

use Psr\Log\LoggerInterface;
use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\ExceptionEvent;
use Symfony\Component\HttpKernel\Exception\HttpExceptionInterface;
use Symfony\Component\HttpKernel\KernelEvents;

#[AsEventListener(event: KernelEvents::EXCEPTION)]
class ExceptionListener
{
    public function __construct(
        private LoggerInterface $logger,
        private bool $debug = false
    ) {}
    
    public function onKernelException(ExceptionEvent $event): void
    {
        $exception = $event->getThrowable();
        
        // Log the full exception details
        $this->logger->error('Exception occurred', [
            'message' => $exception->getMessage(),
            'file' => $exception->getFile(),
            'line' => $exception->getLine(),
            'trace' => $exception->getTraceAsString()
        ]);
        
        // Prepare generic response (don't expose internal details)
        $statusCode = $exception instanceof HttpExceptionInterface 
            ? $exception->getStatusCode() 
            : 500;
        
        $message = $this->debug 
            ? $exception->getMessage()
            : 'An error occurred';
        
        $response = new JsonResponse([
            'error' => $message,
            'status' => $statusCode
        ], $statusCode);
        
        $event->setResponse($response);
    }
}
```

### Secure Logging
```php
<?php
namespace App\Service;

use Psr\Log\LoggerInterface;

class AuditLogger
{
    public function __construct(
        private LoggerInterface $logger,
        private LoggerInterface $securityLogger
    ) {}
    
    public function logSecurityEvent(
        string $event,
        string $username,
        string $ipAddress,
        bool $success
    ): void {
        $context = [
            'event' => $event,
            'username' => $this->maskSensitiveData($username),
            'ip_address' => $ipAddress,
            'success' => $success,
            'timestamp' => (new \DateTime())->format('c')
        ];
        
        if ($success) {
            $this->securityLogger->info('Security event', $context);
        } else {
            $this->securityLogger->warning('Security event failed', $context);
        }
    }
    
    public function logDataAccess(string $username, string $resource, string $action): void
    {
        $this->logger->info('Data access', [
            'username' => $this->maskSensitiveData($username),
            'resource' => $resource,
            'action' => $action
        ]);
    }
    
    private function maskSensitiveData(string $data): string
    {
        if (strlen($data) <= 2) {
            return '***';
        }
        return substr($data, 0, 2) . '***';
    }
    
    // NEVER log sensitive data
    public function safeLog(array $data): void
    {
        $sensitiveKeys = ['password', 'credit_card', 'ssn', 'token', 'secret'];
        
        foreach ($sensitiveKeys as $key) {
            if (isset($data[$key])) {
                $data[$key] = '[REDACTED]';
            }
        }
        
        $this->logger->info('Operation performed', $data);
    }
}
```

### Monolog Configuration
```yaml
# config/packages/prod/monolog.yaml
monolog:
    handlers:
        main:
            type: fingers_crossed
            action_level: error
            handler: grouped
            excluded_http_codes: [404, 405]
            buffer_size: 50
        
        grouped:
            type: group
            members: [streamed, deduplicated]
        
        streamed:
            type: stream
            path: '%kernel.logs_dir%/%kernel.environment%.log'
            level: debug
            formatter: monolog.formatter.json
        
        security:
            type: stream
            path: '%kernel.logs_dir%/security.log'
            level: info
            channels: ['security']
        
        deduplicated:
            type: deduplication
            handler: swift
            time: 60
        
        swift:
            type: swift_mailer
            from_email: 'alerts@example.com'
            to_email: 'security@example.com'
            subject: 'Security Alert'
            level: critical
```

---

## 7. File Upload Security

### Secure File Upload Controller
```php
<?php
namespace App\Controller;

use Symfony\Bundle\FrameworkBundle\Controller\AbstractController;
use Symfony\Component\HttpFoundation\File\Exception\FileException;
use Symfony\Component\HttpFoundation\File\UploadedFile;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\String\Slugger\SluggerInterface;

class FileUploadController extends AbstractController
{
    private const ALLOWED_MIME_TYPES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'application/pdf',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    ];
    
    private const MAX_FILE_SIZE = 10485760; // 10MB
    
    #[Route('/upload', methods: ['POST'])]
    public function upload(Request $request, SluggerInterface $slugger): Response
    {
        /** @var UploadedFile $file */
        $file = $request->files->get('file');
        
        if (!$file) {
            return $this->json(['error' => 'No file uploaded'], 400);
        }
        
        // Validate file size
        if ($file->getSize() > self::MAX_FILE_SIZE) {
            return $this->json(['error' => 'File too large'], 400);
        }
        
        // Validate MIME type
        if (!in_array($file->getMimeType(), self::ALLOWED_MIME_TYPES, true)) {
            return $this->json(['error' => 'Invalid file type'], 400);
        }
        
        // Validate file extension
        $extension = $file->guessExtension();
        $allowedExtensions = ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'doc', 'docx'];
        
        if (!in_array($extension, $allowedExtensions, true)) {
            return $this->json(['error' => 'Invalid file extension'], 400);
        }
        
        // Generate secure filename
        $originalFilename = pathinfo($file->getClientOriginalName(), PATHINFO_FILENAME);
        $safeFilename = $slugger->slug($originalFilename);
        $newFilename = $safeFilename . '-' . uniqid() . '.' . $extension;
        
        // Move file to secure directory
        try {
            $uploadDir = $this->getParameter('upload_directory');
            $file->move($uploadDir, $newFilename);
            
            // Set restrictive permissions
            chmod($uploadDir . '/' . $newFilename, 0644);
            
            return $this->json([
                'status' => 'success',
                'filename' => $newFilename
            ]);
            
        } catch (FileException $e) {
            return $this->json(['error' => 'Upload failed'], 500);
        }
    }
}
```

---

## 8. Database Security

### Doctrine Query Security
```php
<?php
namespace App\Repository;

use App\Entity\Product;
use Doctrine\Bundle\DoctrineBundle\Repository\ServiceEntityRepository;
use Doctrine\Persistence\ManagerRegistry;

class ProductRepository extends ServiceEntityRepository
{
    public function __construct(ManagerRegistry $registry)
    {
        parent::__construct($registry, Product::class);
    }
    
    // ✅ Safe: Parameterized query
    public function findByCategory(string $category, int $limit = 10): array
    {
        return $this->createQueryBuilder('p')
            ->where('p.category = :category')
            ->andWhere('p.active = :active')
            ->setParameter('category', $category)
            ->setParameter('active', true)
            ->setMaxResults($limit)
            ->getQuery()
            ->getResult();
    }
    
    // ✅ Safe: Using Criteria
    public function findByCriteria(array $filters): array
    {
        $qb = $this->createQueryBuilder('p');
        
        if (isset($filters['minPrice'])) {
            $qb->andWhere('p.price >= :minPrice')
               ->setParameter('minPrice', $filters['minPrice']);
        }
        
        if (isset($filters['maxPrice'])) {
            $qb->andWhere('p.price <= :maxPrice')
               ->setParameter('maxPrice', $filters['maxPrice']);
        }
        
        return $qb->getQuery()->getResult();
    }
}
```

### Database Connection Security
```yaml
# config/packages/doctrine.yaml
doctrine:
    dbal:
        url: '%env(resolve:DATABASE_URL)%'
        
        # Connection options
        options:
            # Enable SSL/TLS
            !php/const PDO::MYSQL_ATTR_SSL_CA: '/path/to/ca-cert.pem'
            !php/const PDO::MYSQL_ATTR_SSL_VERIFY_SERVER_CERT: true
        
        # Use read-only connection for queries
        default_table_options:
            charset: utf8mb4
            collate: utf8mb4_unicode_ci
```

---

## 9. API Security

### Rate Limiting
```php
<?php
namespace App\EventListener;

use Symfony\Component\EventDispatcher\Attribute\AsEventListener;
use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpKernel\Event\RequestEvent;
use Symfony\Component\HttpKernel\KernelEvents;
use Symfony\Component\RateLimiter\RateLimiterFactory;

#[AsEventListener(event: KernelEvents::REQUEST, priority: 10)]
class RateLimitListener
{
    public function __construct(
        private RateLimiterFactory $apiLimiter
    ) {}
    
    public function onKernelRequest(RequestEvent $event): void
    {
        $request = $event->getRequest();
        
        // Only apply to API routes
        if (!str_starts_with($request->getPathInfo(), '/api/')) {
            return;
        }
        
        $limiter = $this->apiLimiter->create($request->getClientIp());
        
        if (false === $limiter->consume(1)->isAccepted()) {
            $event->setResponse(new JsonResponse([
                'error' => 'Too many requests'
            ], 429));
        }
    }
}
```

### API Key Authentication
```php
<?php
namespace App\Security;

use Symfony\Component\HttpFoundation\JsonResponse;
use Symfony\Component\HttpFoundation\Request;
use Symfony\Component\HttpFoundation\Response;
use Symfony\Component\Security\Core\Authentication\Token\TokenInterface;
use Symfony\Component\Security\Core\Exception\AuthenticationException;
use Symfony\Component\Security\Http\Authenticator\AbstractAuthenticator;
use Symfony\Component\Security\Http\Authenticator\Passport\Badge\UserBadge;
use Symfony\Component\Security\Http\Authenticator\Passport\Passport;
use Symfony\Component\Security\Http\Authenticator\Passport\SelfValidatingPassport;

class ApiKeyAuthenticator extends AbstractAuthenticator
{
    public function supports(Request $request): ?bool
    {
        return $request->headers->has('X-API-KEY');
    }
    
    public function authenticate(Request $request): Passport
    {
        $apiKey = $request->headers->get('X-API-KEY');
        
        if (null === $apiKey) {
            throw new AuthenticationException('No API key provided');
        }
        
        return new SelfValidatingPassport(
            new UserBadge($apiKey, function($apiKey) {
                // Validate API key and return user
                // Hash the API key before comparing
                $hashedKey = hash('sha256', $apiKey);
                return $this->userRepository->findByApiKey($hashedKey);
            })
        );
    }
    
    public function onAuthenticationSuccess(Request $request, TokenInterface $token, string $firewallName): ?Response
    {
        return null;
    }
    
    public function onAuthenticationFailure(Request $request, AuthenticationException $exception): ?Response
    {
        return new JsonResponse([
            'error' => 'Authentication failed'
        ], Response::HTTP_UNAUTHORIZED);
    }
}
```

---

## 10. Dependency Management

### composer.json Security
```json
{
    "require": {
        "php": ">=8.2",
        "symfony/framework-bundle": "^6.4",
        "symfony/security-bundle": "^6.4",
        "symfony/validator": "^6.4",
        "doctrine/orm": "^2.17",
        "firebase/php-jwt": "^6.10"
    },
    "require-dev": {
        "symfony/security-checker": "^1.0"
    },
    "config": {
        "audit": true,
        "optimize-autoloader": true,
        "sort-packages": true
    }
}
```

### Security Audit
```bash
# Check for vulnerabilities
composer audit

# Update dependencies
composer update --with-dependencies

# Check for outdated packages
composer outdated --direct
```

---

## Security Testing

### PHPUnit Security Tests
```php
<?php
namespace App\Tests\Security;

use Symfony\Bundle\FrameworkBundle\Test\WebTestCase;

class SecurityTest extends WebTestCase
{
    public function testSQLInjection(): void
    {
        $client = static::createClient();
        
        $maliciousInput = "' OR '1'='1";
        $client->request('GET', '/user', ['username' => $maliciousInput]);
        
        $this->assertResponseStatusCodeSame(404);
    }
    
    public function testXSSPrevention(): void
    {
        $client = static::createClient();
        
        $xssPayload = '<script>alert("XSS")</script>';
        $client->request('POST', '/comment', [], [], 
            ['CONTENT_TYPE' => 'application/json'],
            json_encode(['text' => $xssPayload])
        );
        
        $this->assertResponseIsSuccessful();
        $this->assertStringNotContainsString('<script>', $client->getResponse()->getContent());
    }
    
    public function testCSRFProtection(): void
    {
        $client = static::createClient();
        
        $client->request('POST', '/form/submit', []);
        
        $this->assertResponseStatusCodeSame(403);
    }
    
    public function testUnauthorizedAccess(): void
    {
        $client = static::createClient();
        
        $client->request('GET', '/admin');
        
        $this->assertResponseRedirects('/login');
    }
}
```

---

## Security Checklist

### Pre-Deployment Security Checklist

- [ ] Dependencies updated and vulnerability-free (composer audit)
- [ ] No hardcoded secrets or credentials
- [ ] Input validation on all user inputs
- [ ] Output escaping in all templates
- [ ] SQL injection prevention (Doctrine ORM/parameterized queries)
- [ ] XSS prevention (Twig auto-escape enabled)
- [ ] CSRF protection enabled
- [ ] Password hashing with bcrypt/argon2
- [ ] Session security configured (httponly, secure, samesite)
- [ ] Security headers configured
- [ ] HTTPS/TLS enforced
- [ ] Error messages sanitized (no sensitive data exposure)
- [ ] Logging excludes sensitive data
- [ ] File upload validation and scanning
- [ ] Rate limiting configured for APIs
- [ ] Database connections secured
- [ ] Authentication and authorization properly implemented
- [ ] Security tests passing
- [ ] Code review completed
- [ ] Penetration testing performed

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP PHP Security Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/PHP_Configuration_Cheat_Sheet.html)
- [Symfony Security Documentation](https://symfony.com/doc/current/security.html)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)
- [PHP Security Best Practices](https://www.php.net/manual/en/security.php)

---

**Version**: 1.0  
**Last Updated**: November 17, 2025  
**Review Frequency**: Quarterly
