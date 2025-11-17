# AI Code Generator - .NET C# Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure .NET C# and .NET Core application development following OWASP Top 10, SANS Top 25, ISO 27034, and industry best practices.

---

## Security Frameworks Reference

### OWASP Top 10 (2021)
1. **A01:2021 – Broken Access Control**
2. **A02:2021 – Cryptographic Failures**
3. **A03:2021 – Injection**
4. **A04:2021 – Insecure Design**
5. **A05:2021 – Security Misconfiguration**
6. **A06:2021 – Vulnerable and Outdated Components**
7. **A07:2021 – Identification and Authentication Failures**
8. **A08:2021 – Software and Data Integrity Failures**
9. **A09:2021 – Security Logging and Monitoring Failures**
10. **A10:2021 – Server-Side Request Forgery (SSRF)**

---

## 1. Input Validation & Injection Prevention (OWASP A03)

### SQL Injection Prevention with Entity Framework Core
```csharp
using Microsoft.EntityFrameworkCore;
using System.ComponentModel.DataAnnotations;

// ✅ ALWAYS use parameterized queries with EF Core
public class UserRepository
{
    private readonly ApplicationDbContext _context;

    public UserRepository(ApplicationDbContext context)
    {
        _context = context;
    }

    // ✅ Correct: Parameterized query
    public async Task<User> GetUserByEmailAsync(string email)
    {
        return await _context.Users
            .FirstOrDefaultAsync(u => u.Email == email);
    }

    // ✅ Correct: Parameterized with multiple conditions
    public async Task<List<User>> SearchUsersAsync(string searchTerm, bool isActive)
    {
        return await _context.Users
            .Where(u => u.Username.Contains(searchTerm) && u.IsActive == isActive)
            .ToListAsync();
    }

    // ❌ NEVER use raw SQL with string concatenation
    public async Task<User> UnsafeQuery(string email)
    {
        // DON'T DO THIS
        // var sql = $"SELECT * FROM Users WHERE Email = '{email}'";
        // return await _context.Users.FromSqlRaw(sql).FirstOrDefaultAsync();
        throw new NotImplementedException("Use parameterized queries");
    }

    // ✅ If raw SQL is needed, use parameters
    public async Task<User> SafeRawQuery(string email)
    {
        return await _context.Users
            .FromSqlInterpolated($"SELECT * FROM Users WHERE Email = {email}")
            .FirstOrDefaultAsync();
    }
}

// DbContext configuration
public class ApplicationDbContext : DbContext
{
    public DbSet<User> Users { get; set; }
    public DbSet<Product> Products { get; set; }

    public ApplicationDbContext(DbContextOptions<ApplicationDbContext> options)
        : base(options)
    {
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        // Configure entities
        modelBuilder.Entity<User>(entity =>
        {
            entity.HasKey(e => e.Id);
            entity.HasIndex(e => e.Email).IsUnique();
            entity.Property(e => e.Email).IsRequired().HasMaxLength(255);
        });
    }
}
```

### Input Validation with Data Annotations
```csharp
using System.ComponentModel.DataAnnotations;
using System.Text.RegularExpressions;

public class RegisterDto
{
    [Required(ErrorMessage = "Username is required")]
    [StringLength(20, MinimumLength = 3, ErrorMessage = "Username must be between 3 and 20 characters")]
    [RegularExpression(@"^[a-zA-Z0-9_-]+$", ErrorMessage = "Username can only contain alphanumeric characters, underscores, and hyphens")]
    public string Username { get; set; }

    [Required(ErrorMessage = "Email is required")]
    [EmailAddress(ErrorMessage = "Invalid email format")]
    [StringLength(255)]
    public string Email { get; set; }

    [Required(ErrorMessage = "Password is required")]
    [StringLength(100, MinimumLength = 12, ErrorMessage = "Password must be at least 12 characters")]
    [RegularExpression(@"^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[@$!%*?&#])[A-Za-z\d@$!%*?&#]{12,}$",
        ErrorMessage = "Password must contain at least one uppercase letter, one lowercase letter, one digit, and one special character")]
    public string Password { get; set; }

    [Required]
    [Compare("Password", ErrorMessage = "Passwords do not match")]
    public string ConfirmPassword { get; set; }

    [Phone(ErrorMessage = "Invalid phone number")]
    public string PhoneNumber { get; set; }

    [Range(18, 120, ErrorMessage = "Age must be between 18 and 120")]
    public int Age { get; set; }

    [Url(ErrorMessage = "Invalid URL")]
    public string Website { get; set; }
}

// Custom validation attribute
public class NoSqlInjectionAttribute : ValidationAttribute
{
    protected override ValidationResult IsValid(object value, ValidationContext validationContext)
    {
        if (value is string input)
        {
            var dangerousPatterns = new[] { "'", "--", "/*", "*/", "xp_", "sp_", ";", "DROP", "SELECT", "INSERT", "DELETE", "UPDATE" };
            
            foreach (var pattern in dangerousPatterns)
            {
                if (input.Contains(pattern, StringComparison.OrdinalIgnoreCase))
                {
                    return new ValidationResult("Input contains potentially dangerous characters");
                }
            }
        }
        return ValidationResult.Success;
    }
}
```

### Input Sanitization
```csharp
using System.Web;
using System.Text.RegularExpressions;

public static class InputSanitizer
{
    // HTML encode for XSS prevention
    public static string SanitizeHtml(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        return HttpUtility.HtmlEncode(input);
    }

    // Remove dangerous characters
    public static string SanitizeInput(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        // Remove control characters
        input = Regex.Replace(input, @"[\x00-\x1F\x7F]", string.Empty);

        // Remove script tags
        input = Regex.Replace(input, @"<script[^>]*>.*?</script>", string.Empty, RegexOptions.IgnoreCase);

        return input;
    }

    // Path traversal prevention
    public static string SanitizeFilePath(string filename)
    {
        if (string.IsNullOrEmpty(filename))
            return filename;

        // Remove path traversal attempts
        filename = filename.Replace("..", string.Empty);
        filename = filename.Replace("/", string.Empty);
        filename = filename.Replace("\\", string.Empty);

        // Allow only safe characters
        return Regex.Replace(filename, @"[^\w\.-]", string.Empty);
    }

    // SQL parameter sanitization (additional layer)
    public static bool ContainsSqlInjection(string input)
    {
        var patterns = new[]
        {
            @"(\b(SELECT|INSERT|UPDATE|DELETE|DROP|CREATE|ALTER|EXEC|EXECUTE)\b)",
            @"(--|;|/\*|\*/)",
            @"(\bOR\b.*=.*)",
            @"(\bAND\b.*=.*)"
        };

        foreach (var pattern in patterns)
        {
            if (Regex.IsMatch(input, pattern, RegexOptions.IgnoreCase))
            {
                return true;
            }
        }

        return false;
    }
}
```

---

## 2. Authentication & Authorization (OWASP A07, A01)

### ASP.NET Core Identity Configuration
```csharp
using Microsoft.AspNetCore.Identity;
using Microsoft.Extensions.DependencyInjection;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        // Configure Identity
        services.AddIdentity<ApplicationUser, IdentityRole>(options =>
        {
            // Password settings
            options.Password.RequireDigit = true;
            options.Password.RequireLowercase = true;
            options.Password.RequireUppercase = true;
            options.Password.RequireNonAlphanumeric = true;
            options.Password.RequiredLength = 12;
            options.Password.RequiredUniqueChars = 4;

            // Lockout settings
            options.Lockout.DefaultLockoutTimeSpan = TimeSpan.FromMinutes(15);
            options.Lockout.MaxFailedAccessAttempts = 5;
            options.Lockout.AllowedForNewUsers = true;

            // User settings
            options.User.RequireUniqueEmail = true;
            options.User.AllowedUserNameCharacters = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-._@+";

            // Sign-in settings
            options.SignIn.RequireConfirmedEmail = true;
            options.SignIn.RequireConfirmedPhoneNumber = false;
        })
        .AddEntityFrameworkStores<ApplicationDbContext>()
        .AddDefaultTokenProviders();

        // Configure cookie settings
        services.ConfigureApplicationCookie(options =>
        {
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
            options.ExpireTimeSpan = TimeSpan.FromMinutes(30);
            options.SlidingExpiration = true;
            options.LoginPath = "/Account/Login";
            options.LogoutPath = "/Account/Logout";
            options.AccessDeniedPath = "/Account/AccessDenied";
        });
    }
}

// User entity
public class ApplicationUser : IdentityUser
{
    public string FirstName { get; set; }
    public string LastName { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? LastLoginAt { get; set; }
    public bool IsActive { get; set; }
}
```

### JWT Authentication
```csharp
using Microsoft.IdentityModel.Tokens;
using System.IdentityModel.Tokens.Jwt;
using System.Security.Claims;
using System.Text;

public class JwtService
{
    private readonly IConfiguration _configuration;

    public JwtService(IConfiguration configuration)
    {
        _configuration = configuration;
    }

    public string GenerateToken(ApplicationUser user, IList<string> roles)
    {
        var claims = new List<Claim>
        {
            new Claim(ClaimTypes.NameIdentifier, user.Id),
            new Claim(ClaimTypes.Name, user.UserName),
            new Claim(ClaimTypes.Email, user.Email),
            new Claim(JwtRegisteredClaimNames.Jti, Guid.NewGuid().ToString())
        };

        // Add role claims
        foreach (var role in roles)
        {
            claims.Add(new Claim(ClaimTypes.Role, role));
        }

        var key = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]));
        var credentials = new SigningCredentials(key, SecurityAlgorithms.HmacSha256);

        var token = new JwtSecurityToken(
            issuer: _configuration["Jwt:Issuer"],
            audience: _configuration["Jwt:Audience"],
            claims: claims,
            expires: DateTime.UtcNow.AddHours(1),
            signingCredentials: credentials
        );

        return new JwtSecurityTokenHandler().WriteToken(token);
    }

    public string GenerateRefreshToken()
    {
        var randomNumber = new byte[32];
        using var rng = System.Security.Cryptography.RandomNumberGenerator.Create();
        rng.GetBytes(randomNumber);
        return Convert.ToBase64String(randomNumber);
    }

    public ClaimsPrincipal GetPrincipalFromToken(string token)
    {
        var tokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = false,
            ValidateIssuerSigningKey = true,
            ValidIssuer = _configuration["Jwt:Issuer"],
            ValidAudience = _configuration["Jwt:Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(_configuration["Jwt:Key"]))
        };

        var tokenHandler = new JwtSecurityTokenHandler();
        var principal = tokenHandler.ValidateToken(token, tokenValidationParameters, out var securityToken);

        if (securityToken is not JwtSecurityToken jwtSecurityToken ||
            !jwtSecurityToken.Header.Alg.Equals(SecurityAlgorithms.HmacSha256, StringComparison.InvariantCultureIgnoreCase))
        {
            throw new SecurityTokenException("Invalid token");
        }

        return principal;
    }
}

// JWT Configuration in Startup
public void ConfigureServices(IServiceCollection services)
{
    services.AddAuthentication(options =>
    {
        options.DefaultAuthenticateScheme = JwtBearerDefaults.AuthenticationScheme;
        options.DefaultChallengeScheme = JwtBearerDefaults.AuthenticationScheme;
    })
    .AddJwtBearer(options =>
    {
        options.RequireHttpsMetadata = true;
        options.SaveToken = true;
        options.TokenValidationParameters = new TokenValidationParameters
        {
            ValidateIssuer = true,
            ValidateAudience = true,
            ValidateLifetime = true,
            ValidateIssuerSigningKey = true,
            ValidIssuer = Configuration["Jwt:Issuer"],
            ValidAudience = Configuration["Jwt:Audience"],
            IssuerSigningKey = new SymmetricSecurityKey(Encoding.UTF8.GetBytes(Configuration["Jwt:Key"])),
            ClockSkew = TimeSpan.Zero
        };
    });
}
```

### Authorization Policies
```csharp
using Microsoft.AspNetCore.Authorization;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddAuthorization(options =>
        {
            // Role-based policies
            options.AddPolicy("AdminOnly", policy => policy.RequireRole("Admin"));
            options.AddPolicy("ManagerOrAdmin", policy => policy.RequireRole("Manager", "Admin"));

            // Claim-based policies
            options.AddPolicy("EmailVerified", policy =>
                policy.RequireClaim("EmailVerified", "true"));

            // Custom policy
            options.AddPolicy("MinimumAge", policy =>
                policy.Requirements.Add(new MinimumAgeRequirement(18)));

            // Multiple requirements
            options.AddPolicy("SeniorAdmin", policy =>
            {
                policy.RequireRole("Admin");
                policy.RequireClaim("Seniority", "Senior");
                policy.RequireAuthenticatedUser();
            });
        });

        services.AddSingleton<IAuthorizationHandler, MinimumAgeHandler>();
    }
}

// Custom authorization requirement
public class MinimumAgeRequirement : IAuthorizationRequirement
{
    public int MinimumAge { get; }

    public MinimumAgeRequirement(int minimumAge)
    {
        MinimumAge = minimumAge;
    }
}

// Custom authorization handler
public class MinimumAgeHandler : AuthorizationHandler<MinimumAgeRequirement>
{
    protected override Task HandleRequirementAsync(
        AuthorizationHandlerContext context,
        MinimumAgeRequirement requirement)
    {
        var dateOfBirthClaim = context.User.FindFirst(c => c.Type == "DateOfBirth");

        if (dateOfBirthClaim == null)
        {
            return Task.CompletedTask;
        }

        var dateOfBirth = Convert.ToDateTime(dateOfBirthClaim.Value);
        var age = DateTime.Today.Year - dateOfBirth.Year;

        if (dateOfBirth.Date > DateTime.Today.AddYears(-age))
        {
            age--;
        }

        if (age >= requirement.MinimumAge)
        {
            context.Succeed(requirement);
        }

        return Task.CompletedTask;
    }
}

// Controller usage
[ApiController]
[Route("api/[controller]")]
public class AdminController : ControllerBase
{
    [HttpGet("users")]
    [Authorize(Policy = "AdminOnly")]
    public IActionResult GetUsers()
    {
        return Ok(new { message = "Admin access granted" });
    }

    [HttpPost("promote")]
    [Authorize(Policy = "SeniorAdmin")]
    public IActionResult PromoteUser([FromBody] PromoteUserDto dto)
    {
        return Ok();
    }
}
```

---

## 3. Cryptography & Data Protection (OWASP A02)

### Password Hashing with ASP.NET Core Identity
```csharp
using Microsoft.AspNetCore.Identity;

public class AuthService
{
    private readonly UserManager<ApplicationUser> _userManager;
    private readonly IPasswordHasher<ApplicationUser> _passwordHasher;

    public AuthService(UserManager<ApplicationUser> userManager, IPasswordHasher<ApplicationUser> passwordHasher)
    {
        _userManager = userManager;
        _passwordHasher = passwordHasher;
    }

    public async Task<IdentityResult> RegisterUserAsync(RegisterDto dto)
    {
        var user = new ApplicationUser
        {
            UserName = dto.Username,
            Email = dto.Email,
            EmailConfirmed = false,
            CreatedAt = DateTime.UtcNow,
            IsActive = true
        };

        // Password is automatically hashed by UserManager
        var result = await _userManager.CreateAsync(user, dto.Password);

        return result;
    }

    public async Task<bool> ValidatePasswordAsync(ApplicationUser user, string password)
    {
        return await _userManager.CheckPasswordAsync(user, password);
    }

    public async Task<IdentityResult> ChangePasswordAsync(ApplicationUser user, string currentPassword, string newPassword)
    {
        return await _userManager.ChangePasswordAsync(user, currentPassword, newPassword);
    }
}
```

### Data Encryption with Data Protection API
```csharp
using Microsoft.AspNetCore.DataProtection;

public class EncryptionService
{
    private readonly IDataProtector _protector;

    public EncryptionService(IDataProtectionProvider provider)
    {
        _protector = provider.CreateProtector("MyApp.Encryption.v1");
    }

    public string Encrypt(string plainText)
    {
        if (string.IsNullOrEmpty(plainText))
            return plainText;

        return _protector.Protect(plainText);
    }

    public string Decrypt(string cipherText)
    {
        if (string.IsNullOrEmpty(cipherText))
            return cipherText;

        try
        {
            return _protector.Unprotect(cipherText);
        }
        catch (Exception)
        {
            // Log error
            return null;
        }
    }

    public byte[] Encrypt(byte[] data)
    {
        if (data == null || data.Length == 0)
            return data;

        return _protector.Protect(data);
    }

    public byte[] Decrypt(byte[] encryptedData)
    {
        if (encryptedData == null || encryptedData.Length == 0)
            return encryptedData;

        try
        {
            return _protector.Unprotect(encryptedData);
        }
        catch (Exception)
        {
            return null;
        }
    }
}

// Configure in Startup
public void ConfigureServices(IServiceCollection services)
{
    services.AddDataProtection()
        .PersistKeysToFileSystem(new DirectoryInfo(@"C:\keys"))
        .SetApplicationName("MyApp")
        .SetDefaultKeyLifetime(TimeSpan.FromDays(90));

    services.AddSingleton<EncryptionService>();
}
```

### AES Encryption
```csharp
using System.Security.Cryptography;

public class AesEncryptionService
{
    private readonly byte[] _key;
    private readonly byte[] _iv;

    public AesEncryptionService(string key, string iv)
    {
        _key = Convert.FromBase64String(key);
        _iv = Convert.FromBase64String(iv);
    }

    public string Encrypt(string plainText)
    {
        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var encryptor = aes.CreateEncryptor(aes.Key, aes.IV);
        using var msEncrypt = new MemoryStream();
        using (var csEncrypt = new CryptoStream(msEncrypt, encryptor, CryptoStreamMode.Write))
        using (var swEncrypt = new StreamWriter(csEncrypt))
        {
            swEncrypt.Write(plainText);
        }

        return Convert.ToBase64String(msEncrypt.ToArray());
    }

    public string Decrypt(string cipherText)
    {
        using var aes = Aes.Create();
        aes.Key = _key;
        aes.IV = _iv;
        aes.Mode = CipherMode.CBC;
        aes.Padding = PaddingMode.PKCS7;

        using var decryptor = aes.CreateDecryptor(aes.Key, aes.IV);
        using var msDecrypt = new MemoryStream(Convert.FromBase64String(cipherText));
        using var csDecrypt = new CryptoStream(msDecrypt, decryptor, CryptoStreamMode.Read);
        using var srDecrypt = new StreamReader(csDecrypt);

        return srDecrypt.ReadToEnd();
    }

    public static (string key, string iv) GenerateKeyAndIV()
    {
        using var aes = Aes.Create();
        aes.GenerateKey();
        aes.GenerateIV();

        return (Convert.ToBase64String(aes.Key), Convert.ToBase64String(aes.IV));
    }
}
```

### Hashing Utilities
```csharp
using System.Security.Cryptography;
using System.Text;

public static class HashingUtility
{
    // SHA256 hashing
    public static string ComputeSha256Hash(string input)
    {
        using var sha256 = SHA256.Create();
        var bytes = Encoding.UTF8.GetBytes(input);
        var hash = sha256.ComputeHash(bytes);
        return Convert.ToBase64String(hash);
    }

    // HMAC-SHA256
    public static string ComputeHmacSha256(string data, string key)
    {
        using var hmac = new HMACSHA256(Encoding.UTF8.GetBytes(key));
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(data));
        return Convert.ToBase64String(hash);
    }

    // Secure random token
    public static string GenerateSecureToken(int length = 32)
    {
        using var rng = RandomNumberGenerator.Create();
        var bytes = new byte[length];
        rng.GetBytes(bytes);
        return Convert.ToBase64String(bytes);
    }

    // Generate cryptographically secure random number
    public static int GenerateSecureRandomNumber(int minValue, int maxValue)
    {
        using var rng = RandomNumberGenerator.Create();
        var bytes = new byte[4];
        rng.GetBytes(bytes);
        var value = BitConverter.ToUInt32(bytes, 0);
        return (int)(minValue + (value % (maxValue - minValue + 1)));
    }
}
```

---

## 4. Secure Configuration (OWASP A05)

### appsettings.json Security
```json
{
  "Logging": {
    "LogLevel": {
      "Default": "Information",
      "Microsoft": "Warning",
      "Microsoft.Hosting.Lifetime": "Information"
    }
  },
  "AllowedHosts": "*",
  "ConnectionStrings": {
    "DefaultConnection": "Server=(localdb)\\mssqllocaldb;Database=MyAppDb;Trusted_Connection=True;MultipleActiveResultSets=true"
  },
  "Jwt": {
    "Key": "YOUR_SECRET_KEY_HERE_MINIMUM_32_CHARACTERS",
    "Issuer": "https://yourdomain.com",
    "Audience": "https://yourdomain.com",
    "ExpiryMinutes": 60
  },
  "Security": {
    "RequireHttps": true,
    "MaxRequestBodySize": 10485760,
    "RateLimitPerMinute": 100
  }
}
```

### User Secrets (Development)
```bash
# Initialize user secrets
dotnet user-secrets init

# Set secrets
dotnet user-secrets set "Jwt:Key" "your-secret-key-here"
dotnet user-secrets set "ConnectionStrings:DefaultConnection" "your-connection-string"
```

```csharp
// Access user secrets in code
public class Startup
{
    public IConfiguration Configuration { get; }

    public Startup(IConfiguration configuration)
    {
        Configuration = configuration;
    }

    public void ConfigureServices(IServiceCollection services)
    {
        var jwtKey = Configuration["Jwt:Key"];
        var connectionString = Configuration.GetConnectionString("DefaultConnection");
    }
}
```

### Environment Variables (Production)
```csharp
public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        // Read from environment variables
        var jwtKey = Environment.GetEnvironmentVariable("JWT_KEY");
        var dbConnection = Environment.GetEnvironmentVariable("DB_CONNECTION_STRING");

        if (string.IsNullOrEmpty(jwtKey))
        {
            throw new InvalidOperationException("JWT_KEY environment variable is not set");
        }
    }
}
```

### Security Headers Middleware
```csharp
public class SecurityHeadersMiddleware
{
    private readonly RequestDelegate _next;

    public SecurityHeadersMiddleware(RequestDelegate next)
    {
        _next = next;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        // Remove server header
        context.Response.Headers.Remove("Server");
        context.Response.Headers.Remove("X-Powered-By");

        // Add security headers
        context.Response.Headers.Add("X-Content-Type-Options", "nosniff");
        context.Response.Headers.Add("X-Frame-Options", "DENY");
        context.Response.Headers.Add("X-XSS-Protection", "1; mode=block");
        context.Response.Headers.Add("Referrer-Policy", "strict-origin-when-cross-origin");
        context.Response.Headers.Add("Permissions-Policy", "geolocation=(), microphone=(), camera=()");
        
        // Content Security Policy
        context.Response.Headers.Add("Content-Security-Policy", 
            "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data: https:; font-src 'self'; connect-src 'self'; frame-ancestors 'none';");

        // Strict Transport Security (HSTS)
        context.Response.Headers.Add("Strict-Transport-Security", "max-age=31536000; includeSubDomains");

        await _next(context);
    }
}

// Register in Startup
public void Configure(IApplicationBuilder app)
{
    app.UseMiddleware<SecurityHeadersMiddleware>();
}
```

---

## 5. CSRF & XSS Protection

### CSRF Protection
```csharp
public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddControllersWithViews(options =>
        {
            // Enable CSRF protection globally
            options.Filters.Add(new AutoValidateAntiforgeryTokenAttribute());
        });

        services.AddAntiforgery(options =>
        {
            options.HeaderName = "X-CSRF-TOKEN";
            options.Cookie.Name = "X-CSRF-TOKEN";
            options.Cookie.HttpOnly = true;
            options.Cookie.SecurePolicy = CookieSecurePolicy.Always;
            options.Cookie.SameSite = SameSiteMode.Strict;
        });
    }
}

// Controller with CSRF validation
[ApiController]
[Route("api/[controller]")]
[ValidateAntiForgeryToken]
public class UserController : ControllerBase
{
    [HttpPost("update")]
    public IActionResult UpdateUser([FromBody] UpdateUserDto dto)
    {
        return Ok();
    }

    // Ignore CSRF for specific endpoint (use carefully)
    [HttpPost("public")]
    [IgnoreAntiforgeryToken]
    public IActionResult PublicEndpoint()
    {
        return Ok();
    }
}

// Razor view
@* @inject Microsoft.AspNetCore.Antiforgery.IAntiforgery Antiforgery
<form method="post">
    @Html.AntiForgeryToken()
    <!-- form fields -->
</form>
*@
```

### XSS Prevention
```csharp
using Microsoft.AspNetCore.Mvc;
using System.Text.Encodings.Web;

public class XssProtectionService
{
    private readonly HtmlEncoder _htmlEncoder;
    private readonly JavaScriptEncoder _jsEncoder;
    private readonly UrlEncoder _urlEncoder;

    public XssProtectionService(HtmlEncoder htmlEncoder, JavaScriptEncoder jsEncoder, UrlEncoder urlEncoder)
    {
        _htmlEncoder = htmlEncoder;
        _jsEncoder = jsEncoder;
        _urlEncoder = urlEncoder;
    }

    public string SanitizeHtml(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        return _htmlEncoder.Encode(input);
    }

    public string SanitizeJavaScript(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        return _jsEncoder.Encode(input);
    }

    public string SanitizeUrl(string input)
    {
        if (string.IsNullOrEmpty(input))
            return input;

        return _urlEncoder.Encode(input);
    }
}

// Razor view - automatic encoding
@* 
@model UserViewModel
<div>
    @* Automatically HTML encoded *@
    <p>@Model.Username</p>
    
    @* Raw HTML (use with caution) *@
    <div>@Html.Raw(Model.SanitizedContent)</div>
</div>
*@
```

---

## 6. Secure HTTP Communication

### HTTPS Configuration
```csharp
public class Program
{
    public static void Main(string[] args)
    {
        CreateHostBuilder(args).Build().Run();
    }

    public static IHostBuilder CreateHostBuilder(string[] args) =>
        Host.CreateDefaultBuilder(args)
            .ConfigureWebHostDefaults(webBuilder =>
            {
                webBuilder.UseStartup<Startup>();
                webBuilder.UseKestrel(options =>
                {
                    options.AddServerHeader = false;
                    
                    // Force HTTPS
                    options.ConfigureHttpsDefaults(httpsOptions =>
                    {
                        httpsOptions.SslProtocols = System.Security.Authentication.SslProtocols.Tls12 | 
                                                   System.Security.Authentication.SslProtocols.Tls13;
                    });
                });
            });
}

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        // HTTPS redirection
        services.AddHttpsRedirection(options =>
        {
            options.RedirectStatusCode = StatusCodes.Status307TemporaryRedirect;
            options.HttpsPort = 443;
        });

        // HSTS
        services.AddHsts(options =>
        {
            options.Preload = true;
            options.IncludeSubDomains = true;
            options.MaxAge = TimeSpan.FromDays(365);
        });
    }

    public void Configure(IApplicationBuilder app, IWebHostEnvironment env)
    {
        if (!env.IsDevelopment())
        {
            app.UseHsts();
        }

        app.UseHttpsRedirection();
        app.UseRouting();
        app.UseAuthentication();
        app.UseAuthorization();
        app.UseEndpoints(endpoints =>
        {
            endpoints.MapControllers();
        });
    }
}
```

### HttpClient with Certificate Pinning
```csharp
using System.Net.Http;
using System.Security.Cryptography.X509Certificates;

public class SecureHttpClientFactory
{
    public HttpClient CreateClient()
    {
        var handler = new HttpClientHandler
        {
            ServerCertificateCustomValidationCallback = ValidateCertificate
        };

        var client = new HttpClient(handler)
        {
            Timeout = TimeSpan.FromSeconds(30)
        };

        client.DefaultRequestHeaders.Add("User-Agent", "MyApp/1.0");

        return client;
    }

    private bool ValidateCertificate(
        HttpRequestMessage request,
        X509Certificate2 certificate,
        X509Chain chain,
        System.Net.Security.SslPolicyErrors sslPolicyErrors)
    {
        // In production, implement certificate pinning
        if (sslPolicyErrors == System.Net.Security.SslPolicyErrors.None)
        {
            return true;
        }

        // Validate certificate thumbprint
        var expectedThumbprint = "YOUR_CERTIFICATE_THUMBPRINT";
        return certificate.Thumbprint.Equals(expectedThumbprint, StringComparison.OrdinalIgnoreCase);
    }
}

// Typed HTTP client
public class ApiClient
{
    private readonly HttpClient _httpClient;

    public ApiClient(HttpClient httpClient)
    {
        _httpClient = httpClient;
    }

    public async Task<T> GetAsync<T>(string url)
    {
        var response = await _httpClient.GetAsync(url);
        response.EnsureSuccessStatusCode();

        var content = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<T>(content);
    }

    public async Task<T> PostAsync<T>(string url, object data)
    {
        var json = JsonSerializer.Serialize(data);
        var content = new StringContent(json, Encoding.UTF8, "application/json");

        var response = await _httpClient.PostAsync(url, content);
        response.EnsureSuccessStatusCode();

        var responseContent = await response.Content.ReadAsStringAsync();
        return JsonSerializer.Deserialize<T>(responseContent);
    }
}

// Register in Startup
public void ConfigureServices(IServiceCollection services)
{
    services.AddHttpClient<ApiClient>(client =>
    {
        client.BaseAddress = new Uri("https://api.example.com");
        client.Timeout = TimeSpan.FromSeconds(30);
    })
    .ConfigurePrimaryHttpMessageHandler(() => new HttpClientHandler
    {
        ServerCertificateCustomValidationCallback = (request, cert, chain, errors) =>
        {
            // Implement certificate validation
            return errors == System.Net.Security.SslPolicyErrors.None;
        }
    });
}
```

---

## 7. Error Handling & Logging (OWASP A09)

### Global Exception Handling
```csharp
public class GlobalExceptionMiddleware
{
    private readonly RequestDelegate _next;
    private readonly ILogger<GlobalExceptionMiddleware> _logger;

    public GlobalExceptionMiddleware(RequestDelegate next, ILogger<GlobalExceptionMiddleware> logger)
    {
        _next = next;
        _logger = logger;
    }

    public async Task InvokeAsync(HttpContext context)
    {
        try
        {
            await _next(context);
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "An unhandled exception occurred");
            await HandleExceptionAsync(context, ex);
        }
    }

    private static Task HandleExceptionAsync(HttpContext context, Exception exception)
    {
        context.Response.ContentType = "application/json";
        context.Response.StatusCode = exception switch
        {
            UnauthorizedAccessException => StatusCodes.Status401Unauthorized,
            KeyNotFoundException => StatusCodes.Status404NotFound,
            ArgumentException => StatusCodes.Status400BadRequest,
            _ => StatusCodes.Status500InternalServerError
        };

        var response = new
        {
            error = "An error occurred processing your request",
            // ❌ DON'T expose detailed error messages in production
            // message = exception.Message,
            // stackTrace = exception.StackTrace
        };

        return context.Response.WriteAsJsonAsync(response);
    }
}
```

### Secure Logging
```csharp
using Microsoft.Extensions.Logging;
using Serilog;

public class Program
{
    public static void Main(string[] args)
    {
        // Configure Serilog
        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .MinimumLevel.Override("Microsoft", Serilog.Events.LogEventLevel.Warning)
            .Enrich.FromLogContext()
            .WriteTo.Console()
            .WriteTo.File(
                "logs/app-.txt",
                rollingInterval: RollingInterval.Day,
                retainedFileCountLimit: 30,
                outputTemplate: "{Timestamp:yyyy-MM-dd HH:mm:ss.fff zzz} [{Level}] {Message}{NewLine}{Exception}")
            .CreateLogger();

        try
        {
            CreateHostBuilder(args).Build().Run();
        }
        catch (Exception ex)
        {
            Log.Fatal(ex, "Application startup failed");
        }
        finally
        {
            Log.CloseAndFlush();
        }
    }

    public static IHostBuilder CreateHostBuilder(string[] args) =>
        Host.CreateDefaultBuilder(args)
            .UseSerilog()
            .ConfigureWebHostDefaults(webBuilder =>
            {
                webBuilder.UseStartup<Startup>();
            });
}

public class UserService
{
    private readonly ILogger<UserService> _logger;

    public UserService(ILogger<UserService> logger)
    {
        _logger = logger;
    }

    public async Task<User> GetUserAsync(string userId)
    {
        _logger.LogInformation("Retrieving user with ID: {UserId}", userId);

        try
        {
            // Get user
            var user = await _context.Users.FindAsync(userId);
            return user;
        }
        catch (Exception ex)
        {
            _logger.LogError(ex, "Error retrieving user with ID: {UserId}", userId);
            throw;
        }
    }

    // ❌ NEVER log sensitive data
    public void DoNotLogSensitiveData()
    {
        // DON'T DO THIS
        // _logger.LogInformation("User password: {Password}", password);
        // _logger.LogInformation("Credit card: {Card}", cardNumber);
        // _logger.LogInformation("Token: {Token}", authToken);
    }

    public void LogSecurityEvent(string eventType, string userId)
    {
        _logger.LogWarning("Security Event: {EventType} for User: {UserId}", eventType, userId);
    }
}
```

---

## 8. File Upload Security

### Secure File Upload
```csharp
using Microsoft.AspNetCore.Http;
using System.IO;

public class FileUploadService
{
    private readonly string[] _allowedExtensions = { ".jpg", ".jpeg", ".png", ".pdf", ".docx" };
    private readonly long _maxFileSize = 10 * 1024 * 1024; // 10MB
    private readonly string _uploadPath = "uploads";

    public async Task<string> UploadFileAsync(IFormFile file)
    {
        // Validate file
        ValidateFile(file);

        // Generate unique filename
        var fileName = $"{Guid.NewGuid()}{Path.GetExtension(file.FileName)}";
        var filePath = Path.Combine(_uploadPath, fileName);

        // Ensure directory exists
        Directory.CreateDirectory(_uploadPath);

        // Save file
        using (var stream = new FileStream(filePath, FileMode.Create))
        {
            await file.CopyToAsync(stream);
        }

        return fileName;
    }

    private void ValidateFile(IFormFile file)
    {
        if (file == null || file.Length == 0)
        {
            throw new ArgumentException("File is empty");
        }

        if (file.Length > _maxFileSize)
        {
            throw new ArgumentException($"File size exceeds maximum allowed size of {_maxFileSize / 1024 / 1024}MB");
        }

        var extension = Path.GetExtension(file.FileName).ToLowerInvariant();
        if (!_allowedExtensions.Contains(extension))
        {
            throw new ArgumentException("File type not allowed");
        }

        // Validate file content matches extension
        if (!IsValidFileContent(file, extension))
        {
            throw new ArgumentException("File content does not match extension");
        }
    }

    private bool IsValidFileContent(IFormFile file, string extension)
    {
        using var reader = new BinaryReader(file.OpenReadStream());
        var signatures = new Dictionary<string, List<byte[]>>
        {
            { ".jpg", new List<byte[]> { new byte[] { 0xFF, 0xD8, 0xFF } } },
            { ".jpeg", new List<byte[]> { new byte[] { 0xFF, 0xD8, 0xFF } } },
            { ".png", new List<byte[]> { new byte[] { 0x89, 0x50, 0x4E, 0x47 } } },
            { ".pdf", new List<byte[]> { new byte[] { 0x25, 0x50, 0x44, 0x46 } } }
        };

        if (!signatures.ContainsKey(extension))
        {
            return true; // Allow if signature check not implemented
        }

        var headerBytes = reader.ReadBytes(8);
        
        return signatures[extension].Any(signature =>
            headerBytes.Take(signature.Length).SequenceEqual(signature));
    }
}

// Controller
[ApiController]
[Route("api/[controller]")]
public class FileController : ControllerBase
{
    private readonly FileUploadService _fileUploadService;

    public FileController(FileUploadService fileUploadService)
    {
        _fileUploadService = fileUploadService;
    }

    [HttpPost("upload")]
    [RequestSizeLimit(10485760)] // 10MB
    public async Task<IActionResult> Upload(IFormFile file)
    {
        try
        {
            var fileName = await _fileUploadService.UploadFileAsync(file);
            return Ok(new { fileName });
        }
        catch (ArgumentException ex)
        {
            return BadRequest(new { error = ex.Message });
        }
    }
}
```

---

## 9. Rate Limiting & DDoS Protection

### Rate Limiting Middleware
```csharp
using Microsoft.AspNetCore.RateLimiting;
using System.Threading.RateLimiting;

public class Startup
{
    public void ConfigureServices(IServiceCollection services)
    {
        services.AddRateLimiter(options =>
        {
            // Fixed window rate limiting
            options.AddFixedWindowLimiter("fixed", opt =>
            {
                opt.PermitLimit = 100;
                opt.Window = TimeSpan.FromMinutes(1);
                opt.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
                opt.QueueLimit = 5;
            });

            // Sliding window rate limiting
            options.AddSlidingWindowLimiter("sliding", opt =>
            {
                opt.PermitLimit = 100;
                opt.Window = TimeSpan.FromMinutes(1);
                opt.SegmentsPerWindow = 4;
                opt.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
                opt.QueueLimit = 5;
            });

            // Token bucket rate limiting
            options.AddTokenBucketLimiter("token", opt =>
            {
                opt.TokenLimit = 100;
                opt.ReplenishmentPeriod = TimeSpan.FromMinutes(1);
                opt.TokensPerPeriod = 100;
                opt.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
                opt.QueueLimit = 5;
            });

            // Concurrency limiting
            options.AddConcurrencyLimiter("concurrency", opt =>
            {
                opt.PermitLimit = 10;
                opt.QueueProcessingOrder = QueueProcessingOrder.OldestFirst;
                opt.QueueLimit = 5;
            });

            options.OnRejected = async (context, token) =>
            {
                context.HttpContext.Response.StatusCode = StatusCodes.Status429TooManyRequests;
                await context.HttpContext.Response.WriteAsync("Too many requests. Please try again later.", token);
            };
        });
    }

    public void Configure(IApplicationBuilder app)
    {
        app.UseRateLimiter();
    }
}

// Apply rate limiting to controllers
[ApiController]
[Route("api/[controller]")]
[EnableRateLimiting("sliding")]
public class UserController : ControllerBase
{
    [HttpGet]
    [EnableRateLimiting("fixed")]
    public IActionResult Get()
    {
        return Ok();
    }

    [HttpPost]
    [DisableRateLimiting] // Disable for specific endpoint
    public IActionResult Create()
    {
        return Ok();
    }
}
```

---

## 10. Dependency Management (OWASP A06)

### NuGet Package Security
```bash
# Check for vulnerable packages
dotnet list package --vulnerable

# Check for deprecated packages
dotnet list package --deprecated

# Check for outdated packages
dotnet list package --outdated

# Update packages
dotnet add package Microsoft.AspNetCore.Authentication.JwtBearer --version 8.0.0
```

### .csproj Configuration
```xml
<Project Sdk="Microsoft.NET.Sdk.Web">
  <PropertyGroup>
    <TargetFramework>net8.0</TargetFramework>
    <Nullable>enable</Nullable>
    <ImplicitUsings>enable</ImplicitUsings>
    <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
    <UserSecretsId>your-secret-id</UserSecretsId>
  </PropertyGroup>

  <ItemGroup>
    <PackageReference Include="Microsoft.AspNetCore.Authentication.JwtBearer" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore" Version="8.0.0" />
    <PackageReference Include="Microsoft.EntityFrameworkCore.SqlServer" Version="8.0.0" />
    <PackageReference Include="Serilog.AspNetCore" Version="8.0.0" />
  </ItemGroup>
</Project>
```

---

## Security Testing

### Unit Tests
```csharp
using Xunit;
using Microsoft.AspNetCore.Identity;

public class SecurityTests
{
    [Fact]
    public void InputValidator_ValidEmail_ReturnsTrue()
    {
        // Arrange
        var email = "user@example.com";

        // Act
        var result = InputValidator.IsValidEmail(email);

        // Assert
        Assert.True(result);
    }

    [Fact]
    public void InputValidator_InvalidEmail_ReturnsFalse()
    {
        // Arrange
        var email = "invalid-email";

        // Act
        var result = InputValidator.IsValidEmail(email);

        // Assert
        Assert.False(result);
    }

    [Fact]
    public void InputSanitizer_SqlInjectionAttempt_Detected()
    {
        // Arrange
        var input = "'; DROP TABLE Users; --";

        // Act
        var result = InputSanitizer.ContainsSqlInjection(input);

        // Assert
        Assert.True(result);
    }

    [Fact]
    public void AesEncryption_EncryptDecrypt_ReturnsOriginalValue()
    {
        // Arrange
        var (key, iv) = AesEncryptionService.GenerateKeyAndIV();
        var service = new AesEncryptionService(key, iv);
        var plainText = "Sensitive Data";

        // Act
        var encrypted = service.Encrypt(plainText);
        var decrypted = service.Decrypt(encrypted);

        // Assert
        Assert.NotEqual(plainText, encrypted);
        Assert.Equal(plainText, decrypted);
    }

    [Fact]
    public async Task PasswordHasher_ValidPassword_VerifiesSuccessfully()
    {
        // Arrange
        var hasher = new PasswordHasher<ApplicationUser>();
        var user = new ApplicationUser { UserName = "testuser" };
        var password = "SecurePass123!@#";

        // Act
        var hash = hasher.HashPassword(user, password);
        var result = hasher.VerifyHashedPassword(user, hash, password);

        // Assert
        Assert.Equal(PasswordVerificationResult.Success, result);
    }
}
```

---

## Security Checklist

### Pre-Deployment Security Checklist

- [ ] All inputs validated and sanitized
- [ ] SQL injection prevented (parameterized queries)
- [ ] XSS protection enabled
- [ ] CSRF tokens implemented
- [ ] Password hashing with strong algorithms (Identity with PBKDF2)
- [ ] JWT tokens properly signed and validated
- [ ] HTTPS enforced (HSTS enabled)
- [ ] Security headers configured
- [ ] Authentication and authorization implemented
- [ ] Rate limiting configured
- [ ] Error handling without sensitive data exposure
- [ ] Secure logging (no sensitive data)
- [ ] File upload validation
- [ ] Dependency vulnerabilities checked
- [ ] User secrets/environment variables for sensitive data
- [ ] CORS properly configured
- [ ] Session timeout configured
- [ ] Account lockout enabled
- [ ] Email confirmation required
- [ ] Data protection API configured
- [ ] Antiforgery tokens validated
- [ ] Security tests passing

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [Microsoft Security Best Practices](https://docs.microsoft.com/en-us/aspnet/core/security/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)
- [.NET Security Guide](https://docs.microsoft.com/en-us/dotnet/standard/security/)

---

**Version**: 1.0  
**Last Updated**: November 18, 2025  
**Review Frequency**: Quarterly
