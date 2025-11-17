# AI Code Generator - Swift iOS Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure Swift iOS application development following OWASP Mobile Top 10, SANS Top 25, ISO 27034, and industry best practices.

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

### Keychain Storage
```swift
import Security
import Foundation

class KeychainManager {
    
    static let shared = KeychainManager()
    
    private init() {}
    
    // Save data to Keychain
    func save(key: String, data: Data) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecValueData as String: data,
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        ]
        
        // Delete existing item
        SecItemDelete(query as CFDictionary)
        
        let status = SecItemAdd(query as CFDictionary, nil)
        return status == errSecSuccess
    }
    
    // Save string to Keychain
    func save(key: String, value: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        return save(key: key, data: data)
    }
    
    // Retrieve data from Keychain
    func load(key: String) -> Data? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        
        var result: AnyObject?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        
        guard status == errSecSuccess else { return nil }
        return result as? Data
    }
    
    // Retrieve string from Keychain
    func loadString(key: String) -> String? {
        guard let data = load(key: key) else { return nil }
        return String(data: data, encoding: .utf8)
    }
    
    // Delete item from Keychain
    func delete(key: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key
        ]
        
        let status = SecItemDelete(query as CFDictionary)
        return status == errSecSuccess
    }
    
    // Save with biometric protection
    func saveWithBiometric(key: String, value: String) -> Bool {
        guard let data = value.data(using: .utf8) else { return false }
        
        var error: Unmanaged<CFError>?
        guard let accessControl = SecAccessControlCreateWithFlags(
            nil,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            .biometryCurrentSet,
            &error
        ) else {
            return false
        }
        
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: key,
            kSecValueData as String: data,
            kSecAttrAccessControl as String: accessControl
        ]
        
        SecItemDelete(query as CFDictionary)
        let status = SecItemAdd(query as CFDictionary, nil)
        return status == errSecSuccess
    }
}

// Usage
extension KeychainManager {
    enum Keys {
        static let authToken = "auth_token"
        static let refreshToken = "refresh_token"
        static let userPassword = "user_password" // ❌ Avoid storing passwords
    }
}
```

### UserDefaults Security
```swift
import Foundation

// ❌ NEVER store sensitive data in UserDefaults
class InsecureStorage {
    func dontDoThis() {
        // DON'T DO THIS
        // UserDefaults.standard.set("secret_token", forKey: "token")
        // UserDefaults.standard.set("password123", forKey: "password")
    }
}

// ✅ Use UserDefaults only for non-sensitive data
class SecureUserDefaults {
    
    private let defaults = UserDefaults.standard
    
    func saveNonSensitiveData(isDarkMode: Bool) {
        defaults.set(isDarkMode, forKey: "dark_mode")
    }
    
    func saveAppPreference(language: String) {
        defaults.set(language, forKey: "app_language")
    }
}
```

### Core Data Encryption
```swift
import CoreData

class SecureCoreDataStack {
    
    static let shared = SecureCoreDataStack()
    
    private init() {}
    
    lazy var persistentContainer: NSPersistentContainer = {
        let container = NSPersistentContainer(name: "MyApp")
        
        // Enable encryption
        let description = container.persistentStoreDescriptions.first
        description?.setOption(
            FileProtectionType.complete as NSObject,
            forKey: NSPersistentStoreFileProtectionKey
        )
        
        container.loadPersistentStores { description, error in
            if let error = error {
                fatalError("Unable to load persistent stores: \(error)")
            }
        }
        
        return container
    }()
    
    var context: NSManagedObjectContext {
        return persistentContainer.viewContext
    }
    
    func saveContext() {
        let context = persistentContainer.viewContext
        if context.hasChanges {
            do {
                try context.save()
            } catch {
                let nserror = error as NSError
                fatalError("Unresolved error \(nserror), \(nserror.userInfo)")
            }
        }
    }
}

// Entity (never store passwords in Core Data)
@objc(User)
class User: NSManagedObject {
    @NSManaged var id: String
    @NSManaged var username: String
    @NSManaged var email: String
    // ❌ DON'T store password
    // @NSManaged var password: String
}
```

### File Storage with Data Protection
```swift
import Foundation

class SecureFileManager {
    
    static let shared = SecureFileManager()
    
    private let fileManager = FileManager.default
    
    private var documentsDirectory: URL {
        fileManager.urls(for: .documentDirectory, in: .userDomainMask)[0]
    }
    
    func saveSecureFile(filename: String, data: Data) throws {
        let fileURL = documentsDirectory.appendingPathComponent(filename)
        
        // Write data
        try data.write(to: fileURL, options: .completeFileProtection)
        
        // Set file protection
        try fileManager.setAttributes(
            [.protectionKey: FileProtectionType.complete],
            ofItemAtPath: fileURL.path
        )
    }
    
    func readSecureFile(filename: String) throws -> Data {
        let fileURL = documentsDirectory.appendingPathComponent(filename)
        return try Data(contentsOf: fileURL)
    }
    
    func deleteSecureFile(filename: String) throws {
        let fileURL = documentsDirectory.appendingPathComponent(filename)
        try fileManager.removeItem(at: fileURL)
    }
    
    // Prevent backup to iCloud
    func excludeFromBackup(filename: String) throws {
        let fileURL = documentsDirectory.appendingPathComponent(filename)
        var resourceValues = URLResourceValues()
        resourceValues.isExcludedFromBackup = true
        var mutableURL = fileURL
        try mutableURL.setResourceValues(resourceValues)
    }
}
```

---

## 2. Authentication & Authorization (OWASP M1, M3)

### Biometric Authentication
```swift
import LocalAuthentication

class BiometricAuthManager {
    
    static let shared = BiometricAuthManager()
    
    private init() {}
    
    func canAuthenticateWithBiometrics() -> Bool {
        let context = LAContext()
        var error: NSError?
        
        return context.canEvaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            error: &error
        )
    }
    
    func authenticateWithBiometrics(
        reason: String = "Authenticate to access your account",
        completion: @escaping (Bool, Error?) -> Void
    ) {
        let context = LAContext()
        
        // Customize authentication
        context.localizedCancelTitle = "Cancel"
        context.localizedFallbackTitle = "Use Passcode"
        
        context.evaluatePolicy(
            .deviceOwnerAuthenticationWithBiometrics,
            localizedReason: reason
        ) { success, error in
            DispatchQueue.main.async {
                completion(success, error)
            }
        }
    }
    
    func authenticateWithBiometricsOrPasscode(
        reason: String = "Authenticate to continue",
        completion: @escaping (Bool, Error?) -> Void
    ) {
        let context = LAContext()
        
        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: reason
        ) { success, error in
            DispatchQueue.main.async {
                completion(success, error)
            }
        }
    }
    
    func getBiometricType() -> BiometricType {
        let context = LAContext()
        
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) else {
            return .none
        }
        
        switch context.biometryType {
        case .faceID:
            return .faceID
        case .touchID:
            return .touchID
        case .none:
            return .none
        @unknown default:
            return .none
        }
    }
    
    enum BiometricType {
        case faceID
        case touchID
        case none
    }
}
```

### Token Management
```swift
import Foundation

class TokenManager {
    
    static let shared = TokenManager()
    
    private let keychain = KeychainManager.shared
    
    private enum Keys {
        static let accessToken = "access_token"
        static let refreshToken = "refresh_token"
        static let tokenTimestamp = "token_timestamp"
    }
    
    func saveTokens(accessToken: String, refreshToken: String) {
        _ = keychain.save(key: Keys.accessToken, value: accessToken)
        _ = keychain.save(key: Keys.refreshToken, value: refreshToken)
        
        let timestamp = Date().timeIntervalSince1970
        UserDefaults.standard.set(timestamp, forKey: Keys.tokenTimestamp)
    }
    
    func getAccessToken() -> String? {
        return keychain.loadString(key: Keys.accessToken)
    }
    
    func getRefreshToken() -> String? {
        return keychain.loadString(key: Keys.refreshToken)
    }
    
    func isTokenExpired() -> Bool {
        let timestamp = UserDefaults.standard.double(forKey: Keys.tokenTimestamp)
        let currentTime = Date().timeIntervalSince1970
        let tokenLifetime: TimeInterval = 3600 // 1 hour
        
        return (currentTime - timestamp) > tokenLifetime
    }
    
    func clearTokens() {
        _ = keychain.delete(key: Keys.accessToken)
        _ = keychain.delete(key: Keys.refreshToken)
        UserDefaults.standard.removeObject(forKey: Keys.tokenTimestamp)
    }
    
    func getValidToken(completion: @escaping (String?) -> Void) {
        if let token = getAccessToken(), !isTokenExpired() {
            completion(token)
        } else {
            // Attempt to refresh token
            if let refreshToken = getRefreshToken() {
                refreshAccessToken(refreshToken: refreshToken, completion: completion)
            } else {
                completion(nil)
            }
        }
    }
    
    private func refreshAccessToken(refreshToken: String, completion: @escaping (String?) -> Void) {
        // Call API to refresh token
        // On success, save new tokens
        // completion(newAccessToken)
    }
}
```

### JWT Validation
```swift
import Foundation

class JWTValidator {
    
    struct JWTPayload: Codable {
        let userId: String
        let email: String
        let exp: TimeInterval
        let iat: TimeInterval
        
        enum CodingKeys: String, CodingKey {
            case userId = "user_id"
            case email
            case exp
            case iat
        }
    }
    
    func decodeJWT(token: String) -> JWTPayload? {
        let parts = token.components(separatedBy: ".")
        guard parts.count == 3 else { return nil }
        
        // Decode payload (second part)
        let payloadPart = parts[1]
        guard let payloadData = base64UrlDecode(payloadPart) else { return nil }
        
        do {
            let payload = try JSONDecoder().decode(JWTPayload.self, from: payloadData)
            return payload
        } catch {
            return nil
        }
    }
    
    func isTokenValid(token: String) -> Bool {
        guard let payload = decodeJWT(token: token) else { return false }
        
        let currentTime = Date().timeIntervalSince1970
        return currentTime < payload.exp
    }
    
    private func base64UrlDecode(_ string: String) -> Data? {
        var base64 = string
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        
        // Add padding if needed
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        
        return Data(base64Encoded: base64)
    }
}
```

---

## 3. Secure Network Communication (OWASP M5)

### URLSession with Certificate Pinning
```swift
import Foundation

class SecureNetworkManager: NSObject {
    
    static let shared = SecureNetworkManager()
    
    private lazy var session: URLSession = {
        let configuration = URLSessionConfiguration.default
        configuration.timeoutIntervalForRequest = 30
        configuration.timeoutIntervalForResource = 300
        configuration.requestCachePolicy = .reloadIgnoringLocalCacheData
        
        return URLSession(configuration: configuration, delegate: self, delegateQueue: nil)
    }()
    
    // Certificate pins (SHA-256 hash of public key)
    private let certificatePins: [String: [String]] = [
        "api.yourdomain.com": [
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
            "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB=" // Backup pin
        ]
    ]
    
    func request(
        url: URL,
        method: String = "GET",
        headers: [String: String]? = nil,
        body: Data? = nil,
        completion: @escaping (Result<Data, Error>) -> Void
    ) {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = 30
        
        // Add headers
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.setValue("application/json", forHTTPHeaderField: "Accept")
        
        if let headers = headers {
            for (key, value) in headers {
                request.setValue(value, forHTTPHeaderField: key)
            }
        }
        
        // Add authentication token
        if let token = TokenManager.shared.getAccessToken() {
            request.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        }
        
        request.httpBody = body
        
        let task = session.dataTask(with: request) { data, response, error in
            if let error = error {
                completion(.failure(error))
                return
            }
            
            guard let data = data else {
                completion(.failure(NetworkError.noData))
                return
            }
            
            completion(.success(data))
        }
        
        task.resume()
    }
    
    enum NetworkError: Error {
        case noData
        case invalidResponse
        case certificateValidationFailed
    }
}

// MARK: - URLSessionDelegate for Certificate Pinning
extension SecureNetworkManager: URLSessionDelegate {
    
    func urlSession(
        _ session: URLSession,
        didReceive challenge: URLAuthenticationChallenge,
        completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void
    ) {
        guard let serverTrust = challenge.protectionSpace.serverTrust,
              let certificate = SecTrustGetCertificateAtIndex(serverTrust, 0) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        
        // Get host
        let host = challenge.protectionSpace.host
        
        // Get certificate public key
        let serverPublicKey = SecCertificateCopyKey(certificate)
        let serverPublicKeyData = SecKeyCopyExternalRepresentation(serverPublicKey!, nil)
        
        guard let publicKeyData = serverPublicKeyData as Data? else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        
        // Hash the public key
        let publicKeyHash = sha256(data: publicKeyData)
        let publicKeyHashBase64 = publicKeyHash.base64EncodedString()
        
        // Verify against pins
        if let pins = certificatePins[host], pins.contains(publicKeyHashBase64) {
            let credential = URLCredential(trust: serverTrust)
            completionHandler(.useCredential, credential)
        } else {
            completionHandler(.cancelAuthenticationChallenge, nil)
        }
    }
    
    private func sha256(data: Data) -> Data {
        var hash = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        data.withUnsafeBytes {
            _ = CC_SHA256($0.baseAddress, CC_LONG(data.count), &hash)
        }
        return Data(hash)
    }
}

// Import CommonCrypto for SHA256
import CommonCrypto
```

### ATS (App Transport Security) Configuration
```swift
// Info.plist configuration
/*
<key>NSAppTransportSecurity</key>
<dict>
    <!-- Require HTTPS for all connections -->
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    
    <!-- Exception for specific domains (use sparingly) -->
    <key>NSExceptionDomains</key>
    <dict>
        <key>localhost</key>
        <dict>
            <key>NSExceptionAllowsInsecureHTTPLoads</key>
            <true/>
        </dict>
    </dict>
</dict>
*/
```

### Alamofire with Security
```swift
import Alamofire

class SecureAlamofireManager {
    
    static let shared = SecureAlamofireManager()
    
    private let session: Session
    
    private init() {
        // Certificate pinning
        let evaluators: [String: ServerTrustEvaluating] = [
            "api.yourdomain.com": PublicKeysTrustEvaluator()
        ]
        
        let serverTrustManager = ServerTrustManager(evaluators: evaluators)
        
        session = Session(
            configuration: URLSessionConfiguration.default,
            serverTrustManager: serverTrustManager
        )
    }
    
    func request(
        url: String,
        method: HTTPMethod = .get,
        parameters: Parameters? = nil,
        completion: @escaping (Result<Data, Error>) -> Void
    ) {
        var headers: HTTPHeaders = [
            "Content-Type": "application/json",
            "Accept": "application/json"
        ]
        
        if let token = TokenManager.shared.getAccessToken() {
            headers.add(.authorization(bearerToken: token))
        }
        
        session.request(url, method: method, parameters: parameters, headers: headers)
            .validate()
            .responseData { response in
                switch response.result {
                case .success(let data):
                    completion(.success(data))
                case .failure(let error):
                    completion(.failure(error))
                }
            }
    }
}
```

---

## 4. Input Validation & Sanitization (OWASP M4)

### Input Validators
```swift
import Foundation

class InputValidator {
    
    // Email validation
    static func isValidEmail(_ email: String) -> Bool {
        let emailRegex = "[A-Z0-9a-z._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,64}"
        let emailPredicate = NSPredicate(format: "SELF MATCHES %@", emailRegex)
        return emailPredicate.evaluate(with: email)
    }
    
    // Username validation
    static func isValidUsername(_ username: String) -> Bool {
        let usernameRegex = "^[a-zA-Z0-9_-]{3,20}$"
        let usernamePredicate = NSPredicate(format: "SELF MATCHES %@", usernameRegex)
        return usernamePredicate.evaluate(with: username)
    }
    
    // Password validation (strong password)
    static func isValidPassword(_ password: String) -> Bool {
        guard password.count >= 12 else { return false }
        
        let passwordRegex = "^(?=.*[A-Z])(?=.*[a-z])(?=.*\\d)(?=.*[@$!%*?&#])[A-Za-z\\d@$!%*?&#]{12,}$"
        let passwordPredicate = NSPredicate(format: "SELF MATCHES %@", passwordRegex)
        return passwordPredicate.evaluate(with: password)
    }
    
    // Phone number validation
    static func isValidPhoneNumber(_ phone: String) -> Bool {
        let phoneRegex = "^[+]?[0-9]{10,15}$"
        let phonePredicate = NSPredicate(format: "SELF MATCHES %@", phoneRegex)
        return phonePredicate.evaluate(with: phone)
    }
    
    // URL validation (HTTPS only)
    static func isValidHTTPSUrl(_ urlString: String) -> Bool {
        guard let url = URL(string: urlString) else { return false }
        return url.scheme == "https"
    }
    
    // Sanitize input
    static func sanitizeInput(_ input: String) -> String {
        let dangerous = CharacterSet(charactersIn: "<>\"'%;()&+")
        return input.components(separatedBy: dangerous).joined()
    }
    
    // Check for SQL injection patterns
    static func containsSQLInjection(_ input: String) -> Bool {
        let sqlPatterns = ["'", "--", "/*", "*/", "xp_", "sp_", "DROP", "SELECT", "INSERT", "DELETE", "UPDATE"]
        return sqlPatterns.contains { input.uppercased().contains($0) }
    }
}

// Usage with Combine
import Combine

class RegistrationViewModel: ObservableObject {
    
    @Published var email = ""
    @Published var password = ""
    @Published var username = ""
    
    @Published var emailError: String?
    @Published var passwordError: String?
    @Published var usernameError: String?
    
    @Published var isValid = false
    
    private var cancellables = Set<AnyCancellable>()
    
    init() {
        // Validate email
        $email
            .map { InputValidator.isValidEmail($0) ? nil : "Invalid email format" }
            .assign(to: &$emailError)
        
        // Validate password
        $password
            .map { InputValidator.isValidPassword($0) ? nil : "Password must be at least 12 characters with uppercase, lowercase, number, and special character" }
            .assign(to: &$passwordError)
        
        // Validate username
        $username
            .map { InputValidator.isValidUsername($0) ? nil : "Username must be 3-20 alphanumeric characters" }
            .assign(to: &$usernameError)
        
        // Combine all validations
        Publishers.CombineLatest3($emailError, $passwordError, $usernameError)
            .map { $0 == nil && $1 == nil && $2 == nil }
            .assign(to: &$isValid)
    }
}
```

---

## 5. Cryptography (OWASP M10)

### Encryption Utilities
```swift
import CryptoKit
import Foundation

class CryptoManager {
    
    static let shared = CryptoManager()
    
    private init() {}
    
    // Generate symmetric key
    func generateSymmetricKey() -> SymmetricKey {
        return SymmetricKey(size: .bits256)
    }
    
    // Encrypt data with AES-GCM
    func encrypt(data: Data, using key: SymmetricKey) throws -> Data {
        let sealedBox = try AES.GCM.seal(data, using: key)
        guard let combined = sealedBox.combined else {
            throw CryptoError.encryptionFailed
        }
        return combined
    }
    
    // Decrypt data with AES-GCM
    func decrypt(data: Data, using key: SymmetricKey) throws -> Data {
        let sealedBox = try AES.GCM.SealedBox(combined: data)
        return try AES.GCM.open(sealedBox, using: key)
    }
    
    // Encrypt string
    func encrypt(string: String, using key: SymmetricKey) throws -> String {
        guard let data = string.data(using: .utf8) else {
            throw CryptoError.invalidInput
        }
        
        let encrypted = try encrypt(data: data, using: key)
        return encrypted.base64EncodedString()
    }
    
    // Decrypt string
    func decrypt(string: String, using key: SymmetricKey) throws -> String {
        guard let data = Data(base64Encoded: string) else {
            throw CryptoError.invalidInput
        }
        
        let decrypted = try decrypt(data: data, using: key)
        guard let result = String(data: decrypted, encoding: .utf8) else {
            throw CryptoError.decodingFailed
        }
        
        return result
    }
    
    // Hash data with SHA256
    func sha256(data: Data) -> String {
        let hashed = SHA256.hash(data: data)
        return hashed.compactMap { String(format: "%02x", $0) }.joined()
    }
    
    // Hash string
    func sha256(string: String) -> String {
        guard let data = string.data(using: .utf8) else { return "" }
        return sha256(data: data)
    }
    
    // Generate random token
    func generateSecureToken(length: Int = 32) -> String {
        var bytes = [UInt8](repeating: 0, count: length)
        let result = SecRandomCopyBytes(kSecRandomDefault, length, &bytes)
        
        guard result == errSecSuccess else { return "" }
        
        return Data(bytes).base64EncodedString()
    }
    
    enum CryptoError: Error {
        case encryptionFailed
        case decryptionFailed
        case invalidInput
        case decodingFailed
    }
}

// HMAC for data integrity
extension CryptoManager {
    
    func hmac(data: Data, using key: SymmetricKey) -> Data {
        let authenticationCode = HMAC<SHA256>.authenticationCode(for: data, using: key)
        return Data(authenticationCode)
    }
    
    func verifyHMAC(data: Data, mac: Data, using key: SymmetricKey) -> Bool {
        let expectedMAC = hmac(data: data, using: key)
        return expectedMAC == mac
    }
}
```

### Secure Random Generation
```swift
import Security

class SecureRandomGenerator {
    
    static func generateBytes(count: Int) -> Data? {
        var bytes = [UInt8](repeating: 0, count: count)
        let result = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        
        guard result == errSecSuccess else { return nil }
        return Data(bytes)
    }
    
    static func generateInt() -> Int? {
        guard let data = generateBytes(count: MemoryLayout<Int>.size) else {
            return nil
        }
        return data.withUnsafeBytes { $0.load(as: Int.self) }
    }
    
    static func generateString(length: Int) -> String? {
        guard let data = generateBytes(count: length) else { return nil }
        return data.base64EncodedString()
    }
}
```

---

## 6. Security Best Practices

### Jailbreak Detection
```swift
import UIKit

class JailbreakDetector {
    
    static func isJailbroken() -> Bool {
        return checkSuspiciousFiles() || checkSuspiciousApps() || checkFork() || checkSymbolicLinks()
    }
    
    private static func checkSuspiciousFiles() -> Bool {
        let suspiciousPaths = [
            "/Applications/Cydia.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt/",
            "/private/var/lib/cydia",
            "/private/var/stash"
        ]
        
        return suspiciousPaths.contains { FileManager.default.fileExists(atPath: $0) }
    }
    
    private static func checkSuspiciousApps() -> Bool {
        let schemes = ["cydia://", "undecimus://", "sileo://"]
        
        return schemes.contains { scheme in
            guard let url = URL(string: scheme) else { return false }
            return UIApplication.shared.canOpenURL(url)
        }
    }
    
    private static func checkFork() -> Bool {
        let pid = fork()
        if pid >= 0 {
            // Fork succeeded, device is jailbroken
            return true
        }
        return false
    }
    
    private static func checkSymbolicLinks() -> Bool {
        do {
            let path = "/Applications"
            let attributes = try FileManager.default.attributesOfItem(atPath: path)
            if let type = attributes[.type] as? FileAttributeType, type == .typeSymbolicLink {
                return true
            }
        } catch {
            // Error accessing path
        }
        return false
    }
}
```

### Debugger Detection
```swift
import Foundation

class DebuggerDetector {
    
    static func isDebuggerAttached() -> Bool {
        var info = kinfo_proc()
        var mib: [Int32] = [CTL_KERN, KERN_PROC, KERN_PROC_PID, getpid()]
        var size = MemoryLayout<kinfo_proc>.stride
        
        let result = sysctl(&mib, UInt32(mib.count), &info, &size, nil, 0)
        
        return result == 0 && (info.kp_proc.p_flag & P_TRACED) != 0
    }
}
```

### Screenshot Prevention
```swift
import UIKit

class ScreenshotPreventionView: UIView {
    
    private let textField: UITextField = {
        let field = UITextField()
        field.isSecureTextEntry = true
        return field
    }()
    
    override init(frame: CGRect) {
        super.init(frame: frame)
        setupSecurityLayer()
    }
    
    required init?(coder: NSCoder) {
        super.init(coder: coder)
        setupSecurityLayer()
    }
    
    private func setupSecurityLayer() {
        guard let layer = textField.layer.sublayers?.first else { return }
        layer.addSublayer(self.layer)
    }
}

// Detect screenshot
class ScreenshotDetector {
    
    static func observeScreenshots(handler: @escaping () -> Void) -> NSObjectProtocol {
        return NotificationCenter.default.addObserver(
            forName: UIApplication.userDidTakeScreenshotNotification,
            object: nil,
            queue: .main
        ) { _ in
            handler()
        }
    }
}
```

### Secure Logging
```swift
import os.log

class SecureLogger {
    
    static let shared = SecureLogger()
    
    private let logger: Logger
    
    private init() {
        logger = Logger(subsystem: Bundle.main.bundleIdentifier ?? "com.app", category: "security")
    }
    
    func log(_ message: String, type: OSLogType = .default) {
        #if DEBUG
        logger.log(level: type, "\(message)")
        #else
        // In production, only log errors and warnings
        if type == .error || type == .fault {
            logger.log(level: type, "\(message)")
        }
        #endif
    }
    
    func logSecurityEvent(_ event: String) {
        log("Security Event: \(event)", type: .info)
    }
    
    // ❌ NEVER log sensitive data
    func doNotLog() {
        // logger.log("Password: \(password)")  // DON'T DO THIS
        // logger.log("Token: \(token)")  // DON'T DO THIS
        // logger.log("Credit Card: \(card)")  // DON'T DO THIS
    }
    
    func logWithPrivacy(message: String) {
        // Use privacy annotations
        logger.log("\(message, privacy: .private)")
    }
}
```

---

## 7. Privacy Controls (OWASP M6)

### Permission Management
```swift
import AVFoundation
import Photos
import CoreLocation

class PermissionManager {
    
    // Camera permission
    static func requestCameraPermission(completion: @escaping (Bool) -> Void) {
        let status = AVCaptureDevice.authorizationStatus(for: .video)
        
        switch status {
        case .authorized:
            completion(true)
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                DispatchQueue.main.async {
                    completion(granted)
                }
            }
        case .denied, .restricted:
            completion(false)
        @unknown default:
            completion(false)
        }
    }
    
    // Photo library permission
    static func requestPhotoLibraryPermission(completion: @escaping (Bool) -> Void) {
        let status = PHPhotoLibrary.authorizationStatus()
        
        switch status {
        case .authorized, .limited:
            completion(true)
        case .notDetermined:
            PHPhotoLibrary.requestAuthorization { newStatus in
                DispatchQueue.main.async {
                    completion(newStatus == .authorized || newStatus == .limited)
                }
            }
        case .denied, .restricted:
            completion(false)
        @unknown default:
            completion(false)
        }
    }
    
    // Location permission
    static func requestLocationPermission(manager: CLLocationManager) {
        let status = manager.authorizationStatus
        
        switch status {
        case .notDetermined:
            manager.requestWhenInUseAuthorization()
        case .authorizedWhenInUse, .authorizedAlways:
            // Permission granted
            break
        case .denied, .restricted:
            // Show settings alert
            break
        @unknown default:
            break
        }
    }
}
```

### GDPR Compliance
```swift
import Foundation

class PrivacyManager {
    
    static let shared = PrivacyManager()
    
    private let defaults = UserDefaults.standard
    
    private enum Keys {
        static let hasConsent = "user_has_consent"
        static let consentDate = "consent_date"
    }
    
    func hasUserConsent() -> Bool {
        return defaults.bool(forKey: Keys.hasConsent)
    }
    
    func setUserConsent(_ consent: Bool) {
        defaults.set(consent, forKey: Keys.hasConsent)
        if consent {
            defaults.set(Date(), forKey: Keys.consentDate)
        }
    }
    
    func deleteAllUserData() {
        // Delete keychain data
        KeychainManager.shared.delete(key: KeychainManager.Keys.authToken)
        KeychainManager.shared.delete(key: KeychainManager.Keys.refreshToken)
        
        // Delete UserDefaults
        if let bundleID = Bundle.main.bundleIdentifier {
            defaults.removePersistentDomain(forName: bundleID)
        }
        
        // Delete Core Data
        SecureCoreDataStack.shared.persistentContainer.viewContext.reset()
        
        // Delete files
        if let documentsURL = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first {
            try? FileManager.default.removeItem(at: documentsURL)
        }
        
        // Clear cache
        URLCache.shared.removeAllCachedResponses()
    }
    
    func exportUserData() -> [String: Any] {
        // Export user data in portable format (GDPR right to data portability)
        return [
            "user_id": "user123",
            "email": "user@example.com",
            "preferences": [:],
            "activity_log": []
        ]
    }
}
```

---

## 8. Secure Configuration

### Info.plist Security
```xml
<!-- Info.plist -->
<dict>
    <!-- Disable HTTP -->
    <key>NSAppTransportSecurity</key>
    <dict>
        <key>NSAllowsArbitraryLoads</key>
        <false/>
    </dict>
    
    <!-- Camera usage description -->
    <key>NSCameraUsageDescription</key>
    <string>We need camera access to take photos</string>
    
    <!-- Photo library usage -->
    <key>NSPhotoLibraryUsageDescription</key>
    <string>We need access to save photos</string>
    
    <!-- Location usage -->
    <key>NSLocationWhenInUseUsageDescription</key>
    <string>We need your location to provide nearby services</string>
    
    <!-- Face ID -->
    <key>NSFaceIDUsageDescription</key>
    <string>Use Face ID to securely access your account</string>
    
    <!-- Prevent backup -->
    <key>ITSAppUsesNonExemptEncryption</key>
    <false/>
</dict>
```

### Build Configuration
```swift
// Different configurations for Debug and Release

#if DEBUG
let apiBaseURL = "https://dev-api.yourdomain.com"
let enableLogging = true
#else
let apiBaseURL = "https://api.yourdomain.com"
let enableLogging = false
#endif

class AppConfig {
    static let shared = AppConfig()
    
    var isDebug: Bool {
        #if DEBUG
        return true
        #else
        return false
        #endif
    }
}
```

---

## Security Testing

### Unit Tests for Security
```swift
import XCTest
@testable import YourApp

class SecurityTests: XCTestCase {
    
    func testInputValidation() {
        // Valid inputs
        XCTAssertTrue(InputValidator.isValidEmail("user@example.com"))
        XCTAssertTrue(InputValidator.isValidPassword("SecurePass123!@#"))
        
        // Invalid inputs
        XCTAssertFalse(InputValidator.isValidEmail("invalid-email"))
        XCTAssertFalse(InputValidator.isValidPassword("weak"))
        
        // SQL injection attempts
        let sqlInjection = "' OR '1'='1"
        XCTAssertTrue(InputValidator.containsSQLInjection(sqlInjection))
    }
    
    func testEncryption() {
        let key = CryptoManager.shared.generateSymmetricKey()
        let plaintext = "Sensitive Data"
        
        do {
            let encrypted = try CryptoManager.shared.encrypt(string: plaintext, using: key)
            let decrypted = try CryptoManager.shared.decrypt(string: encrypted, using: key)
            
            XCTAssertNotEqual(plaintext, encrypted)
            XCTAssertEqual(plaintext, decrypted)
        } catch {
            XCTFail("Encryption/Decryption failed: \(error)")
        }
    }
    
    func testKeychainStorage() {
        let key = "test_key"
        let value = "test_value"
        
        // Save
        XCTAssertTrue(KeychainManager.shared.save(key: key, value: value))
        
        // Retrieve
        XCTAssertEqual(KeychainManager.shared.loadString(key: key), value)
        
        // Delete
        XCTAssertTrue(KeychainManager.shared.delete(key: key))
        XCTAssertNil(KeychainManager.shared.loadString(key: key))
    }
    
    func testJWTValidation() {
        let validator = JWTValidator()
        
        // Test expired token
        let expiredToken = "eyJhbGc..."
        XCTAssertFalse(validator.isTokenValid(token: expiredToken))
        
        // Test malformed token
        let malformedToken = "invalid.token.here"
        XCTAssertNil(validator.decodeJWT(token: malformedToken))
    }
}
```

---

## Security Checklist

### Pre-Release Security Checklist

- [ ] Code obfuscation enabled
- [ ] Bitcode enabled (if applicable)
- [ ] Certificate pinning implemented
- [ ] ATS configured (HTTPS only)
- [ ] Sensitive data stored in Keychain
- [ ] Core Data encrypted
- [ ] No hardcoded secrets or API keys
- [ ] Input validation on all user inputs
- [ ] Biometric authentication implemented (if needed)
- [ ] Jailbreak detection implemented
- [ ] Debugger detection in place
- [ ] Secure logging (no sensitive data)
- [ ] Minimal permissions requested
- [ ] File protection enabled
- [ ] Token refresh mechanism
- [ ] Session timeout configured
- [ ] Error handling (no sensitive info exposure)
- [ ] Security tests passing
- [ ] OWASP dependency check
- [ ] Privacy policy implemented
- [ ] GDPR compliance (if applicable)
- [ ] Screenshot prevention for sensitive screens
- [ ] iCloud backup disabled for sensitive data
- [ ] Debug logs disabled in release

---

## Additional Resources

- [OWASP Mobile Top 10](https://owasp.org/www-project-mobile-top-10/)
- [Apple Security Guide](https://support.apple.com/guide/security/welcome/web)
- [iOS App Security Best Practices](https://developer.apple.com/security/)
- [Swift Security Guide](https://swift.org/documentation/security/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)

---

**Version**: 1.0  
**Last Updated**: November 17, 2025  
**Review Frequency**: Quarterly
