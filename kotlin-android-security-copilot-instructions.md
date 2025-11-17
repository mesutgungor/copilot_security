# AI Code Generator - Kotlin Android Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure Kotlin Android application development following OWASP Mobile Top 10, SANS Top 25, ISO 27034, and industry best practices.

---

## Security Frameworks Reference

### OWASP Mobile Top 10 (2024)
1. **M1: Improper Credential Usage**
2. **M2: Inadequate Supply Chain Security**
3. **M3: Insecure Authentication/Authorization**
4. **M4: Insufficient Input/Output Validation**
5. **M5: Insecure Communication**
6. **M6: Inadequate Privacy Controls**
7. **M7: Insufficient Binary Protections**
8. **M8: Security Misconfiguration**
9. **M9: Insecure Data Storage**
10. **M10: Insufficient Cryptography**

---

## 1. Secure Data Storage (OWASP M9)

### Encrypted SharedPreferences
```kotlin
import android.content.Context
import androidx.security.crypto.EncryptedSharedPreferences
import androidx.security.crypto.MasterKey

class SecurePreferences(context: Context) {
    
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()
    
    private val encryptedPrefs = EncryptedSharedPreferences.create(
        context,
        "secure_prefs",
        masterKey,
        EncryptedSharedPreferences.PrefKeyEncryptionScheme.AES256_SIV,
        EncryptedSharedPreferences.PrefValueEncryptionScheme.AES256_GCM
    )
    
    fun saveToken(token: String) {
        encryptedPrefs.edit().putString("auth_token", token).apply()
    }
    
    fun getToken(): String? {
        return encryptedPrefs.getString("auth_token", null)
    }
    
    fun saveUserCredentials(username: String, password: String) {
        // ❌ NEVER store plain password
        // ✅ Store only if absolutely necessary, and encrypted
        encryptedPrefs.edit().apply {
            putString("username", username)
            // Consider using biometric authentication instead
        }.apply()
    }
    
    fun clearAll() {
        encryptedPrefs.edit().clear().apply()
    }
}
```

### Encrypted File Storage
```kotlin
import androidx.security.crypto.EncryptedFile
import java.io.File
import java.io.InputStream
import java.io.OutputStream

class SecureFileStorage(private val context: Context) {
    
    private val masterKey = MasterKey.Builder(context)
        .setKeyScheme(MasterKey.KeyScheme.AES256_GCM)
        .build()
    
    fun writeEncryptedFile(filename: String, content: ByteArray) {
        val file = File(context.filesDir, filename)
        
        val encryptedFile = EncryptedFile.Builder(
            context,
            file,
            masterKey,
            EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
        ).build()
        
        encryptedFile.openFileOutput().use { outputStream ->
            outputStream.write(content)
        }
    }
    
    fun readEncryptedFile(filename: String): ByteArray {
        val file = File(context.filesDir, filename)
        
        val encryptedFile = EncryptedFile.Builder(
            context,
            file,
            masterKey,
            EncryptedFile.FileEncryptionScheme.AES256_GCM_HKDF_4KB
        ).build()
        
        return encryptedFile.openFileInput().use { inputStream ->
            inputStream.readBytes()
        }
    }
    
    fun deleteFile(filename: String) {
        val file = File(context.filesDir, filename)
        if (file.exists()) {
            file.delete()
        }
    }
}
```

### Room Database Encryption
```kotlin
import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.Room
import net.sqlcipher.database.SQLiteDatabase
import net.sqlcipher.database.SupportFactory

@Database(entities = [User::class], version = 1)
abstract class AppDatabase : RoomDatabase() {
    abstract fun userDao(): UserDao
    
    companion object {
        @Volatile
        private var INSTANCE: AppDatabase? = null
        
        fun getDatabase(context: Context, passphrase: CharArray): AppDatabase {
            return INSTANCE ?: synchronized(this) {
                val factory = SupportFactory(SQLiteDatabase.getBytes(passphrase))
                
                val instance = Room.databaseBuilder(
                    context.applicationContext,
                    AppDatabase::class.java,
                    "secure_database"
                )
                    .openHelperFactory(factory)
                    .fallbackToDestructiveMigration()
                    .build()
                
                INSTANCE = instance
                instance
            }
        }
    }
}

// Entity with sensitive data
@Entity(tableName = "users")
data class User(
    @PrimaryKey val id: Long,
    val username: String,
    val email: String,
    // ❌ NEVER store plain passwords in database
    // val password: String,  // DON'T DO THIS
    val createdAt: Long
)
```

### Secure KeyStore Usage
```kotlin
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class KeyStoreManager {
    
    private val keyStore = KeyStore.getInstance("AndroidKeyStore").apply {
        load(null)
    }
    
    private val keyAlias = "MySecretKey"
    
    fun generateKey() {
        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            "AndroidKeyStore"
        )
        
        val keyGenParameterSpec = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setUserAuthenticationRequired(true) // Requires biometric/PIN
            .setUserAuthenticationValidityDurationSeconds(30)
            .build()
        
        keyGenerator.init(keyGenParameterSpec)
        keyGenerator.generateKey()
    }
    
    fun getKey(): SecretKey? {
        return keyStore.getKey(keyAlias, null) as? SecretKey
    }
    
    fun encrypt(data: ByteArray): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = getKey() ?: throw IllegalStateException("Key not found")
        
        cipher.init(Cipher.ENCRYPT_MODE, key)
        val iv = cipher.iv
        val encrypted = cipher.doFinal(data)
        
        return Pair(encrypted, iv)
    }
    
    fun decrypt(encrypted: ByteArray, iv: ByteArray): ByteArray {
        val cipher = Cipher.getInstance("AES/GCM/NoPadding")
        val key = getKey() ?: throw IllegalStateException("Key not found")
        
        val spec = GCMParameterSpec(128, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        
        return cipher.doFinal(encrypted)
    }
}
```

---

## 2. Authentication & Authorization (OWASP M1, M3)

### Biometric Authentication
```kotlin
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity

class BiometricAuthManager(private val activity: FragmentActivity) {
    
    private val biometricManager = BiometricManager.from(activity)
    
    fun canAuthenticateWithBiometrics(): Boolean {
        return when (biometricManager.canAuthenticate(
            BiometricManager.Authenticators.BIOMETRIC_STRONG
        )) {
            BiometricManager.BIOMETRIC_SUCCESS -> true
            BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
            BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE,
            BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED -> false
            else -> false
        }
    }
    
    fun authenticate(
        onSuccess: () -> Unit,
        onError: (String) -> Unit
    ) {
        val executor = ContextCompat.getMainExecutor(activity)
        
        val biometricPrompt = BiometricPrompt(
            activity,
            executor,
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(
                    result: BiometricPrompt.AuthenticationResult
                ) {
                    super.onAuthenticationSucceeded(result)
                    onSuccess()
                }
                
                override fun onAuthenticationError(
                    errorCode: Int,
                    errString: CharSequence
                ) {
                    super.onAuthenticationError(errorCode, errString)
                    onError(errString.toString())
                }
                
                override fun onAuthenticationFailed() {
                    super.onAuthenticationFailed()
                    onError("Authentication failed")
                }
            }
        )
        
        val promptInfo = BiometricPrompt.PromptInfo.Builder()
            .setTitle("Biometric Authentication")
            .setSubtitle("Authenticate to access your account")
            .setNegativeButtonText("Cancel")
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .build()
        
        biometricPrompt.authenticate(promptInfo)
    }
}
```

### Secure Token Management
```kotlin
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flow

class TokenManager(private val securePrefs: SecurePreferences) {
    
    data class TokenPair(
        val accessToken: String,
        val refreshToken: String
    )
    
    fun saveTokens(accessToken: String, refreshToken: String) {
        securePrefs.encryptedPrefs.edit().apply {
            putString("access_token", accessToken)
            putString("refresh_token", refreshToken)
            putLong("token_timestamp", System.currentTimeMillis())
        }.apply()
    }
    
    fun getAccessToken(): String? {
        return securePrefs.encryptedPrefs.getString("access_token", null)
    }
    
    fun getRefreshToken(): String? {
        return securePrefs.encryptedPrefs.getString("refresh_token", null)
    }
    
    fun isTokenExpired(): Boolean {
        val timestamp = securePrefs.encryptedPrefs.getLong("token_timestamp", 0)
        val currentTime = System.currentTimeMillis()
        val tokenLifetime = 3600000 // 1 hour in milliseconds
        
        return (currentTime - timestamp) > tokenLifetime
    }
    
    fun clearTokens() {
        securePrefs.encryptedPrefs.edit().apply {
            remove("access_token")
            remove("refresh_token")
            remove("token_timestamp")
        }.apply()
    }
    
    suspend fun getValidToken(): Flow<String?> = flow {
        val token = getAccessToken()
        
        if (token != null && !isTokenExpired()) {
            emit(token)
        } else {
            // Attempt to refresh token
            val refreshToken = getRefreshToken()
            if (refreshToken != null) {
                // Call refresh token API
                // val newToken = refreshTokenApi(refreshToken)
                // saveTokens(newToken.access, newToken.refresh)
                // emit(newToken.access)
            } else {
                emit(null)
            }
        }
    }
}
```

### JWT Validation
```kotlin
import android.util.Base64
import org.json.JSONObject
import java.nio.charset.StandardCharsets

class JWTValidator {
    
    data class JWTPayload(
        val userId: String,
        val email: String,
        val exp: Long,
        val iat: Long
    )
    
    fun validateAndDecode(token: String): JWTPayload? {
        try {
            val parts = token.split(".")
            if (parts.size != 3) {
                return null
            }
            
            // Decode payload (2nd part)
            val payloadJson = String(
                Base64.decode(parts[1], Base64.URL_SAFE),
                StandardCharsets.UTF_8
            )
            
            val json = JSONObject(payloadJson)
            
            // Validate expiration
            val exp = json.getLong("exp")
            if (System.currentTimeMillis() / 1000 > exp) {
                return null // Token expired
            }
            
            return JWTPayload(
                userId = json.getString("user_id"),
                email = json.getString("email"),
                exp = exp,
                iat = json.getLong("iat")
            )
            
        } catch (e: Exception) {
            return null
        }
    }
    
    fun isTokenValid(token: String): Boolean {
        return validateAndDecode(token) != null
    }
}
```

---

## 3. Secure Network Communication (OWASP M5)

### Secure API Client with OkHttp and Retrofit
```kotlin
import okhttp3.OkHttpClient
import okhttp3.CertificatePinner
import okhttp3.Interceptor
import okhttp3.logging.HttpLoggingInterceptor
import retrofit2.Retrofit
import retrofit2.converter.gson.GsonConverterFactory
import java.util.concurrent.TimeUnit

class SecureApiClient(private val tokenManager: TokenManager) {
    
    private val certificatePinner = CertificatePinner.Builder()
        .add("yourdomain.com", "sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")
        .build()
    
    private val authInterceptor = Interceptor { chain ->
        val originalRequest = chain.request()
        val token = tokenManager.getAccessToken()
        
        val requestBuilder = originalRequest.newBuilder()
        
        if (token != null) {
            requestBuilder.addHeader("Authorization", "Bearer $token")
        }
        
        // Security headers
        requestBuilder.addHeader("X-Client-Version", BuildConfig.VERSION_NAME)
        requestBuilder.addHeader("X-Platform", "Android")
        
        chain.proceed(requestBuilder.build())
    }
    
    private val loggingInterceptor = HttpLoggingInterceptor().apply {
        level = if (BuildConfig.DEBUG) {
            HttpLoggingInterceptor.Level.BODY
        } else {
            HttpLoggingInterceptor.Level.NONE
        }
    }
    
    private val okHttpClient = OkHttpClient.Builder()
        .certificatePinner(certificatePinner)
        .addInterceptor(authInterceptor)
        .addInterceptor(loggingInterceptor)
        .connectTimeout(30, TimeUnit.SECONDS)
        .readTimeout(30, TimeUnit.SECONDS)
        .writeTimeout(30, TimeUnit.SECONDS)
        .build()
    
    val retrofit: Retrofit = Retrofit.Builder()
        .baseUrl("https://api.yourdomain.com/")
        .client(okHttpClient)
        .addConverterFactory(GsonConverterFactory.create())
        .build()
    
    inline fun <reified T> createService(): T {
        return retrofit.create(T::class.java)
    }
}

// Network Security Config (res/xml/network_security_config.xml)
/*
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <domain-config cleartextTrafficPermitted="false">
        <domain includeSubdomains="true">yourdomain.com</domain>
        <pin-set>
            <pin digest="SHA-256">AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=</pin>
            <pin digest="SHA-256">BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
*/

// AndroidManifest.xml
/*
<application
    android:networkSecurityConfig="@xml/network_security_config"
    android:usesCleartextTraffic="false">
</application>
*/
```

### SSL Pinning Verification
```kotlin
import okhttp3.CertificatePinner
import java.security.cert.X509Certificate
import javax.net.ssl.SSLContext
import javax.net.ssl.TrustManager
import javax.net.ssl.X509TrustManager

class SSLPinningHelper {
    
    fun createCertificatePinner(): CertificatePinner {
        return CertificatePinner.Builder()
            .add("*.yourdomain.com", "sha256/XXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX=")
            .add("*.yourdomain.com", "sha256/YYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYYY=") // Backup pin
            .build()
    }
    
    // For self-signed certificates (dev only)
    fun createTrustAllManager(): X509TrustManager {
        return object : X509TrustManager {
            override fun checkClientTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun checkServerTrusted(chain: Array<X509Certificate>, authType: String) {}
            override fun getAcceptedIssuers(): Array<X509Certificate> = arrayOf()
        }
    }
}
```

---

## 4. Input Validation & Injection Prevention (OWASP M4)

### Input Validation
```kotlin
import android.text.TextUtils
import java.util.regex.Pattern

object InputValidator {
    
    private val EMAIL_PATTERN = Pattern.compile(
        "[a-zA-Z0-9+._%\\-]{1,256}@[a-zA-Z0-9][a-zA-Z0-9\\-]{0,64}(\\.[a-zA-Z0-9][a-zA-Z0-9\\-]{0,25})+"
    )
    
    private val USERNAME_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{3,20}$")
    
    private val PASSWORD_PATTERN = Pattern.compile(
        "^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[@\$!%*?&])[A-Za-z\\d@\$!%*?&]{12,}$"
    )
    
    fun isValidEmail(email: String): Boolean {
        return !TextUtils.isEmpty(email) && EMAIL_PATTERN.matcher(email).matches()
    }
    
    fun isValidUsername(username: String): Boolean {
        return !TextUtils.isEmpty(username) && USERNAME_PATTERN.matcher(username).matches()
    }
    
    fun isValidPassword(password: String): Boolean {
        if (password.length < 12) return false
        return PASSWORD_PATTERN.matcher(password).matches()
    }
    
    fun sanitizeInput(input: String): String {
        // Remove potentially dangerous characters
        return input.replace(Regex("[<>\"'%;()&+]"), "")
    }
    
    fun validatePhoneNumber(phone: String): Boolean {
        val phonePattern = Pattern.compile("^[+]?[0-9]{10,15}$")
        return phonePattern.matcher(phone).matches()
    }
    
    fun isValidUrl(url: String): Boolean {
        val urlPattern = Pattern.compile(
            "^https://[a-zA-Z0-9-._~:/?#\\[\\]@!$&'()*+,;=]+$"
        )
        return urlPattern.matcher(url).matches()
    }
}

// Usage in ViewModel
class RegisterViewModel : ViewModel() {
    
    val emailError = MutableLiveData<String?>()
    val passwordError = MutableLiveData<String?>()
    
    fun validateAndRegister(email: String, password: String, username: String) {
        var isValid = true
        
        if (!InputValidator.isValidEmail(email)) {
            emailError.value = "Invalid email format"
            isValid = false
        }
        
        if (!InputValidator.isValidPassword(password)) {
            passwordError.value = "Password must be at least 12 characters with uppercase, lowercase, number, and special character"
            isValid = false
        }
        
        if (!InputValidator.isValidUsername(username)) {
            // Handle username error
            isValid = false
        }
        
        if (isValid) {
            // Proceed with registration
            registerUser(email, password, username)
        }
    }
}
```

### SQL Injection Prevention (Room)
```kotlin
import androidx.room.Dao
import androidx.room.Query
import androidx.room.Insert
import androidx.room.Delete

@Dao
interface UserDao {
    
    // ✅ Safe: Parameterized queries (Room handles this)
    @Query("SELECT * FROM users WHERE username = :username")
    suspend fun findByUsername(username: String): User?
    
    @Query("SELECT * FROM users WHERE email = :email")
    suspend fun findByEmail(email: String): User?
    
    @Query("SELECT * FROM users WHERE id IN (:userIds)")
    suspend fun findByIds(userIds: List<Long>): List<User>
    
    // ✅ Safe: Room automatically parameterizes
    @Insert
    suspend fun insert(user: User)
    
    @Delete
    suspend fun delete(user: User)
    
    // ❌ NEVER use string concatenation for queries
    // @Query("SELECT * FROM users WHERE username = '$username'")  // DON'T DO THIS
}
```

### WebView Security
```kotlin
import android.webkit.WebView
import android.webkit.WebViewClient
import android.webkit.WebSettings

class SecureWebViewHelper {
    
    fun configureSecureWebView(webView: WebView) {
        webView.webViewClient = WebViewClient()
        
        val settings = webView.settings
        
        // Disable JavaScript if not needed
        settings.javaScriptEnabled = false
        
        // If JavaScript is required, enable it carefully
        if (requiresJavaScript()) {
            settings.javaScriptEnabled = true
            // ❌ NEVER add JavaScript interfaces
            // webView.addJavascriptInterface(obj, "interface")  // DON'T DO THIS
        }
        
        // Disable file access
        settings.allowFileAccess = false
        settings.allowContentAccess = false
        
        // Disable mixed content
        settings.mixedContentMode = WebSettings.MIXED_CONTENT_NEVER_ALLOW
        
        // Enable safe browsing
        settings.safeBrowsingEnabled = true
        
        // Disable geolocation
        settings.setGeolocationEnabled(false)
        
        // Clear cache
        webView.clearCache(true)
        webView.clearHistory()
        
        // Load only HTTPS URLs
        webView.loadUrl("https://yourdomain.com")
    }
    
    private fun requiresJavaScript(): Boolean {
        // Determine if JavaScript is absolutely necessary
        return false
    }
}
```

---

## 5. Cryptography (OWASP M10)

### Encryption Utilities
```kotlin
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import java.security.SecureRandom
import android.util.Base64

object CryptoUtils {
    
    private const val ALGORITHM = "AES/GCM/NoPadding"
    private const val KEY_SIZE = 256
    private const val GCM_TAG_LENGTH = 128
    private const val GCM_IV_LENGTH = 12
    
    fun generateKey(): SecretKey {
        val keyGenerator = KeyGenerator.getInstance("AES")
        keyGenerator.init(KEY_SIZE, SecureRandom())
        return keyGenerator.generateKey()
    }
    
    fun encrypt(data: ByteArray, key: SecretKey): Pair<ByteArray, ByteArray> {
        val cipher = Cipher.getInstance(ALGORITHM)
        
        val iv = ByteArray(GCM_IV_LENGTH)
        SecureRandom().nextBytes(iv)
        
        val spec = GCMParameterSpec(GCM_TAG_LENGTH, iv)
        cipher.init(Cipher.ENCRYPT_MODE, key, spec)
        
        val encrypted = cipher.doFinal(data)
        return Pair(encrypted, iv)
    }
    
    fun decrypt(encrypted: ByteArray, key: SecretKey, iv: ByteArray): ByteArray {
        val cipher = Cipher.getInstance(ALGORITHM)
        val spec = GCMParameterSpec(GCM_TAG_LENGTH, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, spec)
        
        return cipher.doFinal(encrypted)
    }
    
    fun encryptString(plaintext: String, key: SecretKey): String {
        val (encrypted, iv) = encrypt(plaintext.toByteArray(), key)
        val combined = iv + encrypted
        return Base64.encodeToString(combined, Base64.NO_WRAP)
    }
    
    fun decryptString(encrypted: String, key: SecretKey): String {
        val combined = Base64.decode(encrypted, Base64.NO_WRAP)
        val iv = combined.sliceArray(0 until GCM_IV_LENGTH)
        val ciphertext = combined.sliceArray(GCM_IV_LENGTH until combined.size)
        
        val decrypted = decrypt(ciphertext, key, iv)
        return String(decrypted)
    }
}

// Hashing utilities
object HashUtils {
    
    fun sha256(data: String): String {
        val digest = java.security.MessageDigest.getInstance("SHA-256")
        val hash = digest.digest(data.toByteArray())
        return hash.joinToString("") { "%02x".format(it) }
    }
    
    fun generateSecureToken(length: Int = 32): String {
        val bytes = ByteArray(length)
        SecureRandom().nextBytes(bytes)
        return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_WRAP)
    }
}
```

---

## 6. Secure Code Practices

### ProGuard/R8 Configuration
```proguard
# proguard-rules.pro

# Keep source file names and line numbers for debugging
-keepattributes SourceFile,LineNumberTable
-renamesourcefileattribute SourceFile

# Remove logging in release builds
-assumenosideeffects class android.util.Log {
    public static *** d(...);
    public static *** v(...);
    public static *** i(...);
    public static *** w(...);
    public static *** e(...);
}

# Obfuscate sensitive classes
-keep class com.yourapp.model.** { *; }

# Keep crash reporting
-keepattributes *Annotation*
-keepattributes Signature
-keepattributes Exceptions

# Don't obfuscate security-related classes (for debugging)
-keep class com.yourapp.security.** { *; }

# Remove debug information
-assumenosideeffects class kotlin.jvm.internal.Intrinsics {
    public static void check*(...);
    public static void throw*(...);
}
```

### Secure Logging
```kotlin
import android.util.Log
import timber.log.Timber

object SecureLogger {
    
    fun init(isDebug: Boolean) {
        if (isDebug) {
            Timber.plant(Timber.DebugTree())
        } else {
            // Plant production tree that filters sensitive data
            Timber.plant(ProductionTree())
        }
    }
    
    fun logSecurityEvent(event: String, details: Map<String, Any>) {
        // Log to secure analytics service
        Timber.tag("Security").i("Event: $event")
    }
    
    // ❌ NEVER log sensitive data
    fun doNotLog() {
        // Log.d("TAG", "Password: $password")  // DON'T DO THIS
        // Log.d("TAG", "Token: $token")  // DON'T DO THIS
        // Log.d("TAG", "Credit Card: $card")  // DON'T DO THIS
    }
    
    class ProductionTree : Timber.Tree() {
        override fun log(priority: Int, tag: String?, message: String, t: Throwable?) {
            if (priority == Log.ERROR || priority == Log.WARN) {
                // Send to crash reporting service (Firebase Crashlytics, etc.)
                // Filter out sensitive information
                val sanitized = sanitizeMessage(message)
                // sendToCrashReporting(sanitized)
            }
        }
        
        private fun sanitizeMessage(message: String): String {
            return message.replace(Regex("password=\\w+"), "password=[REDACTED]")
                .replace(Regex("token=\\w+"), "token=[REDACTED]")
        }
    }
}
```

### Root Detection
```kotlin
import java.io.File

class RootDetection {
    
    fun isDeviceRooted(): Boolean {
        return checkRootMethod1() || checkRootMethod2() || checkRootMethod3()
    }
    
    private fun checkRootMethod1(): Boolean {
        val buildTags = android.os.Build.TAGS
        return buildTags != null && buildTags.contains("test-keys")
    }
    
    private fun checkRootMethod2(): Boolean {
        val paths = arrayOf(
            "/system/app/Superuser.apk",
            "/sbin/su",
            "/system/bin/su",
            "/system/xbin/su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/system/sd/xbin/su",
            "/system/bin/failsafe/su",
            "/data/local/su",
            "/su/bin/su"
        )
        
        return paths.any { File(it).exists() }
    }
    
    private fun checkRootMethod3(): Boolean {
        var process: Process? = null
        return try {
            process = Runtime.getRuntime().exec(arrayOf("/system/xbin/which", "su"))
            val input = java.io.BufferedReader(
                java.io.InputStreamReader(process.inputStream)
            )
            input.readLine() != null
        } catch (e: Exception) {
            false
        } finally {
            process?.destroy()
        }
    }
    
    fun handleRootedDevice() {
        if (isDeviceRooted()) {
            // Show warning to user
            // Limit functionality
            // Or disable app entirely for sensitive operations
        }
    }
}
```

### Tamper Detection
```kotlin
import android.content.Context
import android.content.pm.PackageManager
import java.security.MessageDigest

class TamperDetection(private val context: Context) {
    
    fun verifyAppSignature(): Boolean {
        val expectedSignature = "YOUR_EXPECTED_SIGNATURE_HASH"
        
        return try {
            val packageInfo = context.packageManager.getPackageInfo(
                context.packageName,
                PackageManager.GET_SIGNATURES
            )
            
            val signature = packageInfo.signatures[0]
            val md = MessageDigest.getInstance("SHA-256")
            val digest = md.digest(signature.toByteArray())
            val hexString = digest.joinToString("") { "%02x".format(it) }
            
            hexString == expectedSignature
        } catch (e: Exception) {
            false
        }
    }
    
    fun isDebugBuild(): Boolean {
        return BuildConfig.DEBUG
    }
    
    fun isEmulator(): Boolean {
        return (Build.FINGERPRINT.startsWith("generic")
                || Build.FINGERPRINT.startsWith("unknown")
                || Build.MODEL.contains("google_sdk")
                || Build.MODEL.contains("Emulator")
                || Build.MODEL.contains("Android SDK built for x86")
                || Build.MANUFACTURER.contains("Genymotion")
                || Build.BRAND.startsWith("generic") && Build.DEVICE.startsWith("generic"))
    }
}
```

---

## 7. Privacy Controls (OWASP M6)

### Permission Handling
```kotlin
import android.Manifest
import android.content.pm.PackageManager
import androidx.activity.result.contract.ActivityResultContracts
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment

class PermissionManager(private val fragment: Fragment) {
    
    private val requestPermissionLauncher = fragment.registerForActivityResult(
        ActivityResultContracts.RequestPermission()
    ) { isGranted: Boolean ->
        if (isGranted) {
            // Permission granted
            onPermissionGranted()
        } else {
            // Permission denied
            onPermissionDenied()
        }
    }
    
    fun requestCameraPermission() {
        when {
            hasPermission(Manifest.permission.CAMERA) -> {
                // Permission already granted
                onPermissionGranted()
            }
            fragment.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA) -> {
                // Show rationale
                showPermissionRationale()
            }
            else -> {
                // Request permission
                requestPermissionLauncher.launch(Manifest.permission.CAMERA)
            }
        }
    }
    
    private fun hasPermission(permission: String): Boolean {
        return ContextCompat.checkSelfPermission(
            fragment.requireContext(),
            permission
        ) == PackageManager.PERMISSION_GRANTED
    }
    
    private fun showPermissionRationale() {
        // Show dialog explaining why permission is needed
    }
    
    private fun onPermissionGranted() {
        // Handle permission granted
    }
    
    private fun onPermissionDenied() {
        // Handle permission denied
    }
}
```

### Data Privacy
```kotlin
// AndroidManifest.xml - Minimal permissions
/*
<manifest>
    <!-- Only request necessary permissions -->
    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.ACCESS_NETWORK_STATE" />
    
    <!-- For Android 11+ scoped storage -->
    <application
        android:requestLegacyExternalStorage="false"
        android:preserveLegacyExternalStorage="false">
    </application>
</manifest>
*/

// GDPR Compliance Helper
class PrivacyManager(private val context: Context) {
    
    private val prefs = context.getSharedPreferences("privacy_prefs", Context.MODE_PRIVATE)
    
    fun hasUserConsent(): Boolean {
        return prefs.getBoolean("user_consent", false)
    }
    
    fun setUserConsent(consent: Boolean) {
        prefs.edit().putBoolean("user_consent", consent).apply()
    }
    
    fun deleteUserData() {
        // Delete all user data
        context.getSharedPreferences("user_prefs", Context.MODE_PRIVATE)
            .edit().clear().apply()
        
        // Clear database
        // database.clearAllTables()
        
        // Delete files
        context.filesDir.listFiles()?.forEach { it.delete() }
        
        // Clear cache
        context.cacheDir.listFiles()?.forEach { it.delete() }
    }
    
    fun exportUserData(): String {
        // Export user data in portable format (GDPR right to data portability)
        return """
            {
                "user_data": {},
                "preferences": {},
                "activity_log": []
            }
        """.trimIndent()
    }
}
```

---

## 8. Secure Configuration (OWASP M8)

### Gradle Configuration
```gradle
// build.gradle (app level)
android {
    compileSdk 34
    
    defaultConfig {
        minSdk 26
        targetSdk 34
        
        // Security configuration
        multiDexEnabled true
        
        // ProGuard
        proguardFiles getDefaultProguardFile('proguard-android-optimize.txt'), 'proguard-rules.pro'
    }
    
    buildTypes {
        release {
            minifyEnabled true
            shrinkResources true
            debuggable false
            
            // Use different signing configs
            signingConfig signingConfigs.release
        }
        
        debug {
            minifyEnabled false
            debuggable true
            applicationIdSuffix ".debug"
        }
    }
    
    // Security features
    buildFeatures {
        buildConfig true
    }
    
    // Disable unused features
    buildFeatures {
        dataBinding false
        viewBinding true
    }
}

dependencies {
    // Security libraries
    implementation "androidx.security:security-crypto:1.1.0-alpha06"
    implementation "com.squareup.okhttp3:okhttp:4.12.0"
    implementation "net.zetetic:android-database-sqlcipher:4.5.4"
    implementation "androidx.biometric:biometric:1.2.0-alpha05"
    
    // Remove unused dependencies
}
```

---

## Security Testing

### Unit Tests for Security
```kotlin
import org.junit.Test
import org.junit.Assert.*

class SecurityTests {
    
    @Test
    fun testInputValidation() {
        // Valid inputs
        assertTrue(InputValidator.isValidEmail("user@example.com"))
        assertTrue(InputValidator.isValidPassword("SecurePass123!@#"))
        
        // Invalid inputs
        assertFalse(InputValidator.isValidEmail("invalid-email"))
        assertFalse(InputValidator.isValidPassword("weak"))
        
        // SQL injection attempts
        val sqlInjection = "' OR '1'='1"
        assertFalse(InputValidator.isValidUsername(sqlInjection))
    }
    
    @Test
    fun testEncryption() {
        val key = CryptoUtils.generateKey()
        val plaintext = "Sensitive Data"
        
        val encrypted = CryptoUtils.encryptString(plaintext, key)
        val decrypted = CryptoUtils.decryptString(encrypted, key)
        
        assertNotEquals(plaintext, encrypted)
        assertEquals(plaintext, decrypted)
    }
    
    @Test
    fun testTokenValidation() {
        val validator = JWTValidator()
        
        // Test expired token
        val expiredToken = "eyJhbGc..."
        assertFalse(validator.isTokenValid(expiredToken))
        
        // Test malformed token
        val malformedToken = "invalid.token.here"
        assertFalse(validator.isTokenValid(malformedToken))
    }
    
    @Test
    fun testRootDetection() {
        val rootDetection = RootDetection()
        // Test should not fail on rooted devices (handle gracefully)
        val isRooted = rootDetection.isDeviceRooted()
        // Log result for manual verification
    }
}
```

---

## Security Checklist

### Pre-Release Security Checklist

- [ ] ProGuard/R8 enabled for release builds
- [ ] Code obfuscation configured
- [ ] Certificate pinning implemented
- [ ] Network security config configured (HTTPS only)
- [ ] Sensitive data encrypted (SharedPreferences, Database)
- [ ] No hardcoded secrets or API keys
- [ ] Input validation on all user inputs
- [ ] Biometric authentication implemented (if applicable)
- [ ] Root detection implemented
- [ ] Tamper detection implemented
- [ ] Logging disabled in production (no sensitive data)
- [ ] Minimal permissions requested
- [ ] WebView configured securely
- [ ] Secure random number generation
- [ ] SSL/TLS certificate validation
- [ ] Token refresh mechanism implemented
- [ ] Session timeout configured
- [ ] Proper error handling (no stack traces to users)
- [ ] Security tests passing
- [ ] OWASP dependency check passed
- [ ] Privacy policy implemented
- [ ] GDPR compliance (if applicable)
- [ ] Backup disabled for sensitive data
- [ ] Screen capture disabled for sensitive screens
- [ ] Debuggable flag set to false

---

## Additional Resources

- [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/)
- [Android Security Best Practices](https://developer.android.com/topic/security/best-practices)
- [Kotlin Security Guide](https://kotlinlang.org/docs/security.html)
- [Android Keystore System](https://developer.android.com/training/articles/keystore)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)

---

**Version**: 1.0  
**Last Updated**: November 17, 2025  
**Review Frequency**: Quarterly
