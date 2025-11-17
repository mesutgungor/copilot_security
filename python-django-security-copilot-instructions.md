# AI Code Generator - Python & Django Framework Security Instructions

## Purpose
Comprehensive guidelines for AI-assisted secure Python and Django Framework application development following OWASP Top 10, SANS Top 25, ISO 27034, and industry best practices.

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
```python
# VULNERABLE to SQL Injection
def get_user_by_username(username):
    query = f"SELECT * FROM users WHERE username = '{username}'"
    cursor.execute(query)
    return cursor.fetchone()
```

#### ✅ USE DJANGO ORM (Recommended)
```python
from django.db import models
from django.contrib.auth.models import AbstractUser

# Models
class User(AbstractUser):
    email = models.EmailField(unique=True)
    is_active = models.BooleanField(default=True)
    created_at = models.DateTimeField(auto_now_add=True)
    
    class Meta:
        db_table = 'users'
        indexes = [
            models.Index(fields=['email']),
        ]

# Safe queries using Django ORM
from django.shortcuts import get_object_or_404
from .models import User

# ✅ Safe: Django ORM
def get_user_by_username(username):
    return User.objects.filter(username=username).first()

def get_user_by_email(email):
    return get_object_or_404(User, email=email)

# ✅ Safe: Using Q objects for complex queries
from django.db.models import Q

def search_users(search_term):
    return User.objects.filter(
        Q(username__icontains=search_term) | Q(email__icontains=search_term)
    )

# ✅ Safe: Parameterized raw SQL (if needed)
from django.db import connection

def get_active_users_raw():
    with connection.cursor() as cursor:
        cursor.execute(
            "SELECT * FROM users WHERE is_active = %s",
            [True]
        )
        return cursor.fetchall()
```

### Cross-Site Scripting (XSS) Prevention (OWASP A03, CWE-79)

#### Input Validation with Django Forms
```python
from django import forms
from django.core.validators import RegexValidator, EmailValidator
from django.core.exceptions import ValidationError
import re

class UserRegistrationForm(forms.Form):
    username = forms.CharField(
        max_length=50,
        min_length=3,
        validators=[
            RegexValidator(
                regex=r'^[a-zA-Z0-9_-]+$',
                message='Username can only contain letters, numbers, underscores and hyphens'
            )
        ]
    )
    
    email = forms.EmailField(
        validators=[EmailValidator(message='Enter a valid email address')]
    )
    
    password = forms.CharField(
        max_length=100,
        min_length=12,
        widget=forms.PasswordInput
    )
    
    bio = forms.CharField(
        max_length=500,
        required=False,
        widget=forms.Textarea
    )
    
    def clean_password(self):
        password = self.cleaned_data.get('password')
        
        if len(password) < 12:
            raise ValidationError('Password must be at least 12 characters')
        
        if not re.search(r'[A-Z]', password):
            raise ValidationError('Password must contain uppercase letter')
        
        if not re.search(r'[a-z]', password):
            raise ValidationError('Password must contain lowercase letter')
        
        if not re.search(r'\d', password):
            raise ValidationError('Password must contain number')
        
        if not re.search(r'[!@#$%^&*(),.?":{}|<>]', password):
            raise ValidationError('Password must contain special character')
        
        return password
    
    def clean_bio(self):
        bio = self.cleaned_data.get('bio', '')
        # Additional validation for bio
        if '<script>' in bio.lower():
            raise ValidationError('Invalid content detected')
        return bio

# Using Django REST Framework Serializers
from rest_framework import serializers

class UserSerializer(serializers.Serializer):
    username = serializers.CharField(
        max_length=50,
        min_length=3,
        validators=[
            RegexValidator(
                regex=r'^[a-zA-Z0-9_-]+$',
                message='Invalid username format'
            )
        ]
    )
    email = serializers.EmailField()
    password = serializers.CharField(min_length=12, write_only=True)
    
    def validate_password(self, value):
        # Custom password validation
        if not re.match(r'^(?=.*[A-Z])(?=.*[a-z])(?=.*\d)(?=.*[@$!%*?&])', value):
            raise serializers.ValidationError(
                'Password must contain uppercase, lowercase, number, and special character'
            )
        return value
```

#### Output Encoding (Django Templates Auto-Escape)
```django
{# Django templates auto-escape by default #}

{# Automatic HTML escaping #}
<p>{{ user_content }}</p>

{# Explicit escaping #}
<p>{{ user_content|escape }}</p>

{# Force escaping #}
<p>{{ user_content|force_escape }}</p>

{# JavaScript context - use json_script #}
{{ data|json_script:"data-json" }}
<script>
    const data = JSON.parse(document.getElementById('data-json').textContent);
</script>

{# URL encoding #}
<a href="?search={{ search_term|urlencode }}">Search</a>

{# Disable escaping (use with extreme caution) #}
{{ trusted_html|safe }}

{# Line breaks to <br> #}
{{ text|linebreaks }}
```

```python
# Manual escaping in Python
from django.utils.html import escape, format_html
from django.utils.safestring import mark_safe
import json

def escape_html(data):
    """Escape HTML special characters"""
    return escape(data)

def safe_format_html(template, *args, **kwargs):
    """Safely format HTML with escaped variables"""
    return format_html(template, *args, **kwargs)

# Example usage
def render_user_content(username, content):
    return format_html(
        '<div class="user-post"><strong>{}</strong>: {}</div>',
        username,
        content
    )

# For JSON in templates
def safe_json(data):
    return mark_safe(json.dumps(data))
```

### Command Injection Prevention (CWE-78)

#### ❌ NEVER DO THIS
```python
# VULNERABLE to command injection
import os

def process_file(filename):
    os.system(f"cat {filename}")
    os.system(f"rm {filename}")
```

#### ✅ SAFE APPROACHES
```python
import subprocess
import os
from pathlib import Path
from django.conf import settings

class SecureFileService:
    ALLOWED_COMMANDS = ['convert', 'ffmpeg', 'zip']
    UPLOAD_DIR = Path(settings.MEDIA_ROOT) / 'uploads'
    
    def read_file(self, filename):
        """Use Python APIs instead of system commands"""
        safe_path = self.get_safe_path(filename)
        
        if not safe_path.exists():
            raise FileNotFoundError('File not found')
        
        return safe_path.read_text()
    
    def delete_file(self, filename):
        """Use Python APIs for file operations"""
        safe_path = self.get_safe_path(filename)
        
        if safe_path.exists():
            safe_path.unlink()
    
    def execute_command_safely(self, command_args):
        """Safely execute commands using subprocess"""
        if command_args[0] not in self.ALLOWED_COMMANDS:
            raise ValueError('Command not allowed')
        
        # Use subprocess with list (never shell=True)
        result = subprocess.run(
            command_args,
            capture_output=True,
            text=True,
            timeout=30,
            check=True
        )
        
        return result.stdout
    
    def get_safe_path(self, filename):
        """Prevent path traversal attacks"""
        # Remove dangerous characters
        safe_filename = os.path.basename(filename)
        
        # Validate filename
        if not re.match(r'^[a-zA-Z0-9_.-]+$', safe_filename):
            raise ValueError('Invalid filename')
        
        # Construct and resolve path
        file_path = (self.UPLOAD_DIR / safe_filename).resolve()
        
        # Ensure path is within allowed directory
        if not str(file_path).startswith(str(self.UPLOAD_DIR)):
            raise ValueError('Path traversal attempt detected')
        
        return file_path
```

### Path Traversal Prevention (CWE-22)
```python
from pathlib import Path
from django.conf import settings
from django.core.exceptions import SuspiciousFileOperation

class SecureFileHandler:
    def __init__(self):
        self.base_dir = Path(settings.MEDIA_ROOT).resolve()
    
    def get_file_path(self, filename):
        """Get safe file path preventing directory traversal"""
        # Remove any path components
        clean_filename = os.path.basename(filename)
        
        # Validate filename
        if not clean_filename or clean_filename.startswith('.'):
            raise SuspiciousFileOperation('Invalid filename')
        
        # Check for dangerous patterns
        if '..' in filename or filename.startswith('/'):
            raise SuspiciousFileOperation('Path traversal attempt')
        
        # Construct full path
        full_path = (self.base_dir / clean_filename).resolve()
        
        # Verify path is within base directory
        if not str(full_path).startswith(str(self.base_dir)):
            raise SuspiciousFileOperation('Access denied')
        
        return full_path
    
    def read_file(self, filename):
        """Safely read file"""
        file_path = self.get_file_path(filename)
        
        if not file_path.exists():
            raise FileNotFoundError('File not found')
        
        return file_path.read_bytes()
```

### XML External Entity (XXE) Prevention (CWE-611)
```python
import xml.etree.ElementTree as ET
from defusedxml import ElementTree as DefusedET
from defusedxml.ElementTree import ParseError

class SecureXMLParser:
    def parse_xml_safely(self, xml_content):
        """Parse XML safely using defusedxml"""
        try:
            # Use defusedxml to prevent XXE
            root = DefusedET.fromstring(xml_content)
            return root
        except ParseError as e:
            raise ValueError(f'Invalid XML: {str(e)}')
    
    def parse_xml_file_safely(self, file_path):
        """Parse XML file safely"""
        try:
            tree = DefusedET.parse(file_path)
            return tree.getroot()
        except ParseError as e:
            raise ValueError(f'Invalid XML file: {str(e)}')
```

---

## 2. Authentication & Authorization

### Django Security Settings

#### settings.py
```python
import os
from pathlib import Path

# Security settings
DEBUG = False  # Always False in production
ALLOWED_HOSTS = ['yourdomain.com', 'www.yourdomain.com']

# Secret key (use environment variable)
SECRET_KEY = os.environ.get('DJANGO_SECRET_KEY')
if not SECRET_KEY:
    raise ValueError('DJANGO_SECRET_KEY environment variable must be set')

# Password validation
AUTH_PASSWORD_VALIDATORS = [
    {
        'NAME': 'django.contrib.auth.password_validation.UserAttributeSimilarityValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.MinimumLengthValidator',
        'OPTIONS': {
            'min_length': 12,
        }
    },
    {
        'NAME': 'django.contrib.auth.password_validation.CommonPasswordValidator',
    },
    {
        'NAME': 'django.contrib.auth.password_validation.NumericPasswordValidator',
    },
]

# Session security
SESSION_COOKIE_SECURE = True  # HTTPS only
SESSION_COOKIE_HTTPONLY = True  # Prevent JavaScript access
SESSION_COOKIE_SAMESITE = 'Strict'  # CSRF protection
SESSION_COOKIE_AGE = 3600  # 1 hour
SESSION_SAVE_EVERY_REQUEST = True
SESSION_EXPIRE_AT_BROWSER_CLOSE = True

# CSRF protection
CSRF_COOKIE_SECURE = True
CSRF_COOKIE_HTTPONLY = True
CSRF_COOKIE_SAMESITE = 'Strict'
CSRF_USE_SESSIONS = True

# Security middleware
MIDDLEWARE = [
    'django.middleware.security.SecurityMiddleware',
    'django.contrib.sessions.middleware.SessionMiddleware',
    'django.middleware.common.CommonMiddleware',
    'django.middleware.csrf.CsrfViewMiddleware',
    'django.contrib.auth.middleware.AuthenticationMiddleware',
    'django.contrib.messages.middleware.MessageMiddleware',
    'django.middleware.clickjacking.XFrameOptionsMiddleware',
]

# Security headers
SECURE_BROWSER_XSS_FILTER = True
SECURE_CONTENT_TYPE_NOSNIFF = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000  # 1 year
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SECURE_HSTS_PRELOAD = True
X_FRAME_OPTIONS = 'DENY'

# Content Security Policy (use django-csp)
CSP_DEFAULT_SRC = ("'self'",)
CSP_SCRIPT_SRC = ("'self'",)
CSP_STYLE_SRC = ("'self'", "'unsafe-inline'")
CSP_IMG_SRC = ("'self'", "data:")
CSP_FONT_SRC = ("'self'",)
CSP_CONNECT_SRC = ("'self'",)
CSP_FRAME_ANCESTORS = ("'none'",)

# Authentication
LOGIN_URL = '/login/'
LOGIN_REDIRECT_URL = '/dashboard/'
LOGOUT_REDIRECT_URL = '/login/'

# Custom user model (optional)
AUTH_USER_MODEL = 'accounts.User'
```

### Custom User Model with Security Features
```python
from django.contrib.auth.models import AbstractUser
from django.db import models
from django.utils import timezone
from datetime import timedelta

class User(AbstractUser):
    email = models.EmailField(unique=True)
    is_active = models.BooleanField(default=True)
    failed_login_attempts = models.IntegerField(default=0)
    locked_until = models.DateTimeField(null=True, blank=True)
    last_password_change = models.DateTimeField(auto_now_add=True)
    two_factor_enabled = models.BooleanField(default=False)
    
    class Meta:
        db_table = 'users'
    
    def is_locked(self):
        """Check if account is locked"""
        if self.locked_until and self.locked_until > timezone.now():
            return True
        return False
    
    def increment_failed_login(self):
        """Increment failed login attempts"""
        self.failed_login_attempts += 1
        
        if self.failed_login_attempts >= 5:
            self.locked_until = timezone.now() + timedelta(minutes=30)
        
        self.save()
    
    def reset_failed_login(self):
        """Reset failed login attempts"""
        self.failed_login_attempts = 0
        self.locked_until = None
        self.save()
    
    def password_needs_reset(self, max_age_days=90):
        """Check if password needs to be reset"""
        age = timezone.now() - self.last_password_change
        return age.days > max_age_days
```

### Authentication Views with Security
```python
from django.contrib.auth import authenticate, login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.hashers import make_password
from django.views.decorators.http import require_http_methods
from django.shortcuts import render, redirect
from django.contrib import messages
from django.core.exceptions import ValidationError
import logging

logger = logging.getLogger('security')

@require_http_methods(["GET", "POST"])
def login_view(request):
    if request.method == 'POST':
        username = request.POST.get('username')
        password = request.POST.get('password')
        
        try:
            user = User.objects.get(username=username)
            
            # Check if account is locked
            if user.is_locked():
                logger.warning(f'Login attempt for locked account: {username}')
                messages.error(request, 'Account is temporarily locked')
                return render(request, 'login.html')
            
            # Authenticate user
            authenticated_user = authenticate(
                request,
                username=username,
                password=password
            )
            
            if authenticated_user is not None:
                # Reset failed attempts
                user.reset_failed_login()
                
                # Log successful login
                logger.info(f'Successful login: {username}')
                
                # Login user
                login(request, authenticated_user)
                
                return redirect('dashboard')
            else:
                # Increment failed attempts
                user.increment_failed_login()
                
                # Log failed attempt
                logger.warning(f'Failed login attempt: {username}')
                
                messages.error(request, 'Invalid credentials')
                
        except User.DoesNotExist:
            logger.warning(f'Login attempt for non-existent user: {username}')
            messages.error(request, 'Invalid credentials')
    
    return render(request, 'login.html')

@login_required
def logout_view(request):
    username = request.user.username
    logout(request)
    logger.info(f'User logged out: {username}')
    return redirect('login')

@require_http_methods(["POST"])
def register_view(request):
    form = UserRegistrationForm(request.POST)
    
    if form.is_valid():
        username = form.cleaned_data['username']
        email = form.cleaned_data['email']
        password = form.cleaned_data['password']
        
        # Check if user exists
        if User.objects.filter(username=username).exists():
            messages.error(request, 'Username already exists')
            return render(request, 'register.html', {'form': form})
        
        # Create user with hashed password
        user = User.objects.create(
            username=username,
            email=email,
            password=make_password(password)
        )
        
        logger.info(f'New user registered: {username}')
        messages.success(request, 'Registration successful')
        
        return redirect('login')
    
    return render(request, 'register.html', {'form': form})
```

### JWT Authentication (Django REST Framework)
```python
from rest_framework_simplejwt.tokens import RefreshToken
from rest_framework_simplejwt.views import TokenObtainPairView
from rest_framework_simplejwt.serializers import TokenObtainPairSerializer
from rest_framework import status
from rest_framework.response import Response
from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import IsAuthenticated

# Settings for JWT
# In settings.py
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'rest_framework_simplejwt.authentication.JWTAuthentication',
    ],
    'DEFAULT_PERMISSION_CLASSES': [
        'rest_framework.permissions.IsAuthenticated',
    ],
}

from datetime import timedelta

SIMPLE_JWT = {
    'ACCESS_TOKEN_LIFETIME': timedelta(hours=1),
    'REFRESH_TOKEN_LIFETIME': timedelta(days=1),
    'ROTATE_REFRESH_TOKENS': True,
    'BLACKLIST_AFTER_ROTATION': True,
    'ALGORITHM': 'HS256',
    'SIGNING_KEY': SECRET_KEY,
    'AUTH_HEADER_TYPES': ('Bearer',),
}

# Custom JWT serializer
class CustomTokenObtainPairSerializer(TokenObtainPairSerializer):
    def validate(self, attrs):
        # Check if account is locked
        user = User.objects.filter(username=attrs['username']).first()
        
        if user and user.is_locked():
            raise ValidationError('Account is temporarily locked')
        
        data = super().validate(attrs)
        
        # Add custom claims
        data['username'] = self.user.username
        data['email'] = self.user.email
        
        return data

class CustomTokenObtainPairView(TokenObtainPairView):
    serializer_class = CustomTokenObtainPairSerializer

# Protected API view
@api_view(['GET'])
@permission_classes([IsAuthenticated])
def protected_view(request):
    return Response({'message': f'Hello {request.user.username}'})
```

### Permission-Based Authorization
```python
from django.contrib.auth.decorators import login_required, permission_required
from django.contrib.auth.mixins import LoginRequiredMixin, PermissionRequiredMixin
from django.core.exceptions import PermissionDenied
from django.views.generic import View

# Function-based views
@login_required
@permission_required('app.view_document', raise_exception=True)
def view_document(request, document_id):
    document = get_object_or_404(Document, id=document_id)
    
    # Additional ownership check
    if document.owner != request.user and not request.user.is_staff:
        raise PermissionDenied
    
    return render(request, 'document.html', {'document': document})

# Class-based views
class DocumentEditView(LoginRequiredMixin, PermissionRequiredMixin, View):
    permission_required = 'app.change_document'
    
    def get(self, request, document_id):
        document = get_object_or_404(Document, id=document_id)
        
        # Check ownership
        if document.owner != request.user and not request.user.is_staff:
            raise PermissionDenied
        
        return render(request, 'edit_document.html', {'document': document})

# Custom permission decorator
def user_is_owner(view_func):
    def wrapper(request, *args, **kwargs):
        document_id = kwargs.get('document_id')
        document = get_object_or_404(Document, id=document_id)
        
        if document.owner != request.user:
            raise PermissionDenied
        
        return view_func(request, *args, **kwargs)
    return wrapper

@login_required
@user_is_owner
def delete_document(request, document_id):
    document = get_object_or_404(Document, id=document_id)
    document.delete()
    return redirect('documents_list')
```

---

## 3. Cryptography & Data Protection (OWASP A02)

### Secure Encryption
```python
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2
import os
import base64

class EncryptionService:
    def __init__(self, key=None):
        if key:
            self.key = key
        else:
            self.key = Fernet.generate_key()
        self.cipher = Fernet(self.key)
    
    def encrypt(self, plaintext):
        """Encrypt data using Fernet (AES-128 in CBC mode)"""
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        return self.cipher.encrypt(plaintext)
    
    def decrypt(self, ciphertext):
        """Decrypt data"""
        decrypted = self.cipher.decrypt(ciphertext)
        return decrypted.decode()
    
    @staticmethod
    def generate_key():
        """Generate new encryption key"""
        return Fernet.generate_key()

class AESGCMEncryption:
    """AES-256-GCM encryption (more secure)"""
    
    def __init__(self, key=None):
        if key:
            self.key = key
        else:
            self.key = AESGCM.generate_key(bit_length=256)
        self.aesgcm = AESGCM(self.key)
    
    def encrypt(self, plaintext, associated_data=None):
        """Encrypt with AES-GCM"""
        if isinstance(plaintext, str):
            plaintext = plaintext.encode()
        
        nonce = os.urandom(12)  # 96-bit nonce
        ciphertext = self.aesgcm.encrypt(nonce, plaintext, associated_data)
        
        # Return nonce + ciphertext
        return base64.b64encode(nonce + ciphertext).decode()
    
    def decrypt(self, encrypted_data, associated_data=None):
        """Decrypt with AES-GCM"""
        data = base64.b64decode(encrypted_data)
        nonce = data[:12]
        ciphertext = data[12:]
        
        plaintext = self.aesgcm.decrypt(nonce, ciphertext, associated_data)
        return plaintext.decode()

# Django field encryption
from django.db import models

class EncryptedTextField(models.TextField):
    """Custom encrypted text field"""
    
    def __init__(self, *args, **kwargs):
        self.encryption_service = EncryptionService()
        super().__init__(*args, **kwargs)
    
    def from_db_value(self, value, expression, connection):
        if value is None:
            return value
        return self.encryption_service.decrypt(value)
    
    def to_python(self, value):
        if isinstance(value, str):
            return value
        if value is None:
            return value
        return self.encryption_service.decrypt(value)
    
    def get_prep_value(self, value):
        if value is None:
            return value
        return self.encryption_service.encrypt(value)
```

### Secure Hashing
```python
import hashlib
import hmac
import secrets

class HashingService:
    @staticmethod
    def hash_sha256(data):
        """SHA-256 hashing"""
        if isinstance(data, str):
            data = data.encode()
        return hashlib.sha256(data).hexdigest()
    
    @staticmethod
    def generate_hmac(data, key):
        """Generate HMAC-SHA256"""
        if isinstance(data, str):
            data = data.encode()
        if isinstance(key, str):
            key = key.encode()
        return hmac.new(key, data, hashlib.sha256).hexdigest()
    
    @staticmethod
    def verify_hmac(data, key, expected_hmac):
        """Verify HMAC (constant-time comparison)"""
        calculated_hmac = HashingService.generate_hmac(data, key)
        return hmac.compare_digest(calculated_hmac, expected_hmac)
    
    @staticmethod
    def generate_token(length=32):
        """Generate cryptographically secure random token"""
        return secrets.token_urlsafe(length)
    
    @staticmethod
    def generate_hex_token(length=32):
        """Generate hex token"""
        return secrets.token_hex(length)
```

### Password Hashing (Django Built-in)
```python
from django.contrib.auth.hashers import make_password, check_password

# Django automatically uses PBKDF2 with SHA256
def hash_password(plain_password):
    """Hash password using Django's default hasher"""
    return make_password(plain_password)

def verify_password(plain_password, hashed_password):
    """Verify password"""
    return check_password(plain_password, hashed_password)
```

---

## 4. File Upload Security

### Secure File Upload View
```python
from django.core.files.storage import FileSystemStorage
from django.core.exceptions import ValidationError
from django.conf import settings
import os
import magic  # python-magic for MIME type detection

class SecureFileUploadView(View):
    ALLOWED_EXTENSIONS = ['jpg', 'jpeg', 'png', 'gif', 'pdf', 'doc', 'docx']
    ALLOWED_MIME_TYPES = [
        'image/jpeg',
        'image/png',
        'image/gif',
        'application/pdf',
        'application/msword',
        'application/vnd.openxmlformats-officedocument.wordprocessingml.document'
    ]
    MAX_FILE_SIZE = 10 * 1024 * 1024  # 10MB
    
    def post(self, request):
        uploaded_file = request.FILES.get('file')
        
        if not uploaded_file:
            return JsonResponse({'error': 'No file uploaded'}, status=400)
        
        try:
            # Validate file size
            if uploaded_file.size > self.MAX_FILE_SIZE:
                raise ValidationError('File size exceeds limit')
            
            # Validate file extension
            file_extension = os.path.splitext(uploaded_file.name)[1][1:].lower()
            if file_extension not in self.ALLOWED_EXTENSIONS:
                raise ValidationError('File type not allowed')
            
            # Validate MIME type (don't trust client)
            mime = magic.from_buffer(uploaded_file.read(1024), mime=True)
            uploaded_file.seek(0)  # Reset file pointer
            
            if mime not in self.ALLOWED_MIME_TYPES:
                raise ValidationError('Invalid file type')
            
            # Generate secure filename
            secure_filename = self.generate_secure_filename(file_extension)
            
            # Save file with restricted permissions
            fs = FileSystemStorage(location=settings.MEDIA_ROOT)
            filename = fs.save(secure_filename, uploaded_file)
            
            # Set file permissions (read-only)
            file_path = os.path.join(settings.MEDIA_ROOT, filename)
            os.chmod(file_path, 0o644)
            
            return JsonResponse({
                'status': 'success',
                'filename': filename
            })
            
        except ValidationError as e:
            return JsonResponse({'error': str(e)}, status=400)
    
    def generate_secure_filename(self, extension):
        """Generate secure random filename"""
        return f"{secrets.token_urlsafe(16)}.{extension}"

# Using Django forms
from django import forms

class FileUploadForm(forms.Form):
    file = forms.FileField()
    
    def clean_file(self):
        file = self.cleaned_data['file']
        
        # Validate size
        if file.size > 10 * 1024 * 1024:
            raise ValidationError('File too large')
        
        # Validate extension
        ext = os.path.splitext(file.name)[1][1:].lower()
        allowed = ['jpg', 'jpeg', 'png', 'pdf']
        if ext not in allowed:
            raise ValidationError('Invalid file type')
        
        return file
```

---

## 5. Error Handling & Logging (OWASP A09)

### Custom Error Handlers
```python
# views.py
from django.shortcuts import render

def handler404(request, exception):
    """Custom 404 error handler"""
    return render(request, '404.html', status=404)

def handler500(request):
    """Custom 500 error handler"""
    return render(request, '500.html', status=500)

def handler403(request, exception):
    """Custom 403 error handler"""
    return render(request, '403.html', status=403)

# In urls.py
handler404 = 'myapp.views.handler404'
handler500 = 'myapp.views.handler500'
handler403 = 'myapp.views.handler403'
```

### Secure Logging Configuration
```python
# settings.py
LOGGING = {
    'version': 1,
    'disable_existing_loggers': False,
    'formatters': {
        'verbose': {
            'format': '{levelname} {asctime} {module} {process:d} {thread:d} {message}',
            'style': '{',
        },
        'simple': {
            'format': '{levelname} {message}',
            'style': '{',
        },
    },
    'filters': {
        'require_debug_false': {
            '()': 'django.utils.log.RequireDebugFalse',
        },
    },
    'handlers': {
        'console': {
            'class': 'logging.StreamHandler',
            'formatter': 'simple',
        },
        'file': {
            'level': 'INFO',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(BASE_DIR, 'logs/django.log'),
            'maxBytes': 1024 * 1024 * 10,  # 10MB
            'backupCount': 5,
            'formatter': 'verbose',
        },
        'security_file': {
            'level': 'WARNING',
            'class': 'logging.handlers.RotatingFileHandler',
            'filename': os.path.join(BASE_DIR, 'logs/security.log'),
            'maxBytes': 1024 * 1024 * 10,
            'backupCount': 10,
            'formatter': 'verbose',
        },
        'mail_admins': {
            'level': 'ERROR',
            'class': 'django.utils.log.AdminEmailHandler',
            'filters': ['require_debug_false'],
        },
    },
    'loggers': {
        'django': {
            'handlers': ['console', 'file'],
            'level': 'INFO',
            'propagate': True,
        },
        'security': {
            'handlers': ['security_file', 'mail_admins'],
            'level': 'WARNING',
            'propagate': False,
        },
    },
}
```

### Audit Logging Service
```python
import logging
from django.utils import timezone

logger = logging.getLogger('security')
audit_logger = logging.getLogger('audit')

class AuditLogger:
    @staticmethod
    def log_security_event(event, username, ip_address, success):
        """Log security events"""
        log_data = {
            'event': event,
            'username': AuditLogger.mask_sensitive(username),
            'ip_address': ip_address,
            'success': success,
            'timestamp': timezone.now().isoformat()
        }
        
        if success:
            logger.info(f"Security event: {event}", extra=log_data)
        else:
            logger.warning(f"Security event failed: {event}", extra=log_data)
    
    @staticmethod
    def log_data_access(username, resource, action):
        """Log data access"""
        audit_logger.info(
            f"User {AuditLogger.mask_sensitive(username)} performed {action} on {resource}"
        )
    
    @staticmethod
    def mask_sensitive(data):
        """Mask sensitive data in logs"""
        if not data or len(data) <= 2:
            return '***'
        return f"{data[:2]}***"
    
    @staticmethod
    def safe_log(data_dict):
        """Log with sensitive data redacted"""
        sensitive_keys = ['password', 'credit_card', 'ssn', 'token', 'secret', 'api_key']
        
        safe_data = data_dict.copy()
        for key in sensitive_keys:
            if key in safe_data:
                safe_data[key] = '[REDACTED]'
        
        logger.info('Operation performed', extra=safe_data)
```

---

## 6. API Security

### Rate Limiting
```python
from django.core.cache import cache
from django.http import JsonResponse
from functools import wraps
import time

def rate_limit(max_requests=10, time_window=60):
    """Rate limiting decorator"""
    def decorator(view_func):
        @wraps(view_func)
        def wrapper(request, *args, **kwargs):
            # Get client IP
            ip = get_client_ip(request)
            cache_key = f'rate_limit_{ip}_{view_func.__name__}'
            
            # Get current request count
            requests = cache.get(cache_key, [])
            now = time.time()
            
            # Remove old requests outside time window
            requests = [req_time for req_time in requests if now - req_time < time_window]
            
            if len(requests) >= max_requests:
                return JsonResponse(
                    {'error': 'Rate limit exceeded'},
                    status=429
                )
            
            # Add current request
            requests.append(now)
            cache.set(cache_key, requests, time_window)
            
            return view_func(request, *args, **kwargs)
        return wrapper
    return decorator

def get_client_ip(request):
    """Get client IP address"""
    x_forwarded_for = request.META.get('HTTP_X_FORWARDED_FOR')
    if x_forwarded_for:
        ip = x_forwarded_for.split(',')[0]
    else:
        ip = request.META.get('REMOTE_ADDR')
    return ip

# Usage
@rate_limit(max_requests=10, time_window=60)
@api_view(['GET'])
def api_endpoint(request):
    return JsonResponse({'message': 'Success'})
```

### API Key Authentication
```python
from rest_framework.authentication import BaseAuthentication
from rest_framework.exceptions import AuthenticationFailed
from django.contrib.auth import get_user_model
import hashlib

User = get_user_model()

class APIKeyAuthentication(BaseAuthentication):
    def authenticate(self, request):
        api_key = request.META.get('HTTP_X_API_KEY')
        
        if not api_key:
            return None
        
        # Hash the API key before lookup (store hashed keys in DB)
        hashed_key = hashlib.sha256(api_key.encode()).hexdigest()
        
        try:
            user = User.objects.get(api_key_hash=hashed_key)
            return (user, None)
        except User.DoesNotExist:
            raise AuthenticationFailed('Invalid API key')

# In settings.py
REST_FRAMEWORK = {
    'DEFAULT_AUTHENTICATION_CLASSES': [
        'myapp.authentication.APIKeyAuthentication',
    ],
}
```

---

## 7. Database Security

### Secure Database Configuration
```python
# settings.py
DATABASES = {
    'default': {
        'ENGINE': 'django.db.backends.postgresql',
        'NAME': os.environ.get('DB_NAME'),
        'USER': os.environ.get('DB_USER'),
        'PASSWORD': os.environ.get('DB_PASSWORD'),
        'HOST': os.environ.get('DB_HOST'),
        'PORT': os.environ.get('DB_PORT', '5432'),
        'OPTIONS': {
            'sslmode': 'require',  # Require SSL connection
            'connect_timeout': 10,
        },
        'CONN_MAX_AGE': 600,  # Connection pooling
    }
}
```

---

## Security Testing

### Django Security Tests
```python
from django.test import TestCase, Client
from django.contrib.auth import get_user_model

User = get_user_model()

class SecurityTestCase(TestCase):
    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username='testuser',
            password='TestPass123!@#'
        )
    
    def test_sql_injection(self):
        """Test SQL injection protection"""
        response = self.client.get('/user/', {'username': "' OR '1'='1"})
        self.assertEqual(response.status_code, 404)
    
    def test_xss_prevention(self):
        """Test XSS prevention"""
        xss_payload = '<script>alert("XSS")</script>'
        response = self.client.post('/comment/', {'text': xss_payload})
        self.assertNotIn('<script>', response.content.decode())
    
    def test_csrf_protection(self):
        """Test CSRF protection"""
        response = self.client.post('/form/', {})
        self.assertEqual(response.status_code, 403)
    
    def test_authentication_required(self):
        """Test authentication requirement"""
        response = self.client.get('/dashboard/')
        self.assertEqual(response.status_code, 302)  # Redirect to login
    
    def test_password_strength(self):
        """Test password validation"""
        weak_passwords = ['password', '12345678', 'qwerty']
        
        for weak_pass in weak_passwords:
            with self.assertRaises(ValidationError):
                User.objects.create_user(
                    username='testuser2',
                    password=weak_pass
                )
```

---

## Security Checklist

### Pre-Deployment Security Checklist

- [ ] DEBUG = False in production
- [ ] SECRET_KEY from environment variable
- [ ] ALLOWED_HOSTS properly configured
- [ ] All dependencies updated (pip list --outdated)
- [ ] Security audit (pip-audit or safety check)
- [ ] HTTPS enforced (SECURE_SSL_REDIRECT = True)
- [ ] Security headers configured
- [ ] CSRF protection enabled
- [ ] Session security configured
- [ ] Password validation enabled
- [ ] Input validation on all forms
- [ ] Output escaping in templates
- [ ] SQL injection prevention (using ORM)
- [ ] File upload validation
- [ ] Rate limiting on APIs
- [ ] Secure logging (no sensitive data)
- [ ] Error messages sanitized
- [ ] Database connections secured (SSL)
- [ ] Static files served securely
- [ ] Admin panel secured
- [ ] Security tests passing

---

## Additional Resources

- [OWASP Top 10](https://owasp.org/www-project-top-ten/)
- [Django Security Documentation](https://docs.djangoproject.com/en/stable/topics/security/)
- [Django Security Checklist](https://docs.djangoproject.com/en/stable/howto/deployment/checklist/)
- [OWASP Python Security](https://owasp.org/www-project-python-security/)
- [CWE/SANS Top 25](https://cwe.mitre.org/top25/)

---

**Version**: 1.0  
**Last Updated**: November 17, 2025  
**Review Frequency**: Quarterly
