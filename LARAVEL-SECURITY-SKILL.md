# 🔐 SKILL COMPLETO: SEGURIDAD EN LARAVEL PHP

## 📋 Tabla de Contenidos
1. [OWASP Top 10 en Laravel](#owasp-top-10)
2. [Autenticación y Autorización](#autenticación)
3. [Encriptación y Hashing](#encriptación)
4. [Inyección SQL y Bases de Datos](#sql-injection)
5. [XSS y Seguridad Frontend](#xss)
6. [CSRF Protection](#csrf)
7. [Carga de Archivos Segura](#file-upload)
8. [API Security (JWT/OAuth2)](#api-security)
9. [Headers HTTP de Seguridad](#http-headers)
10. [WAF y DDoS Protection](#waf-ddos)
11. [Escaneo de Vulnerabilidades](#vulnerability-scanning)
12. [Checklist de Seguridad](#checklist)

---

## 🎯 OWASP TOP 10 EN LARAVEL {#owasp-top-10}

### A01:2021 - Injection (Inyección)

**¿Qué es?**
Atacante inyecta código malicioso (SQL, NoSQL, OS, LDAP) en campos de entrada.

**Cómo prevenir en Laravel:**

```php
// ❌ VULNERABLE - NO USES
$users = DB::select("SELECT * FROM users WHERE email = '$email'");

// ✅ SEGURO - Usa Eloquent
$user = User::where('email', $email)->first();

// ✅ SEGURO - Query Builder con parámetros
$users = DB::table('users')
    ->where('email', $email)
    ->get();

// ✅ SEGURO - Raw query con binding
$users = DB::select('SELECT * FROM users WHERE email = ?', [$email]);
```

**Validación extra:**
```php
// En Controller
$validated = $request->validate([
    'email' => 'required|email|max:255'
]);
```

---

### A02:2021 - Broken Authentication (Autenticación Rota)

**¿Qué es?**
Falla en sistema de autenticación permitiendo acceso no autorizado.

**Soluciones Laravel:**

```php
// 1. Usa el sistema Auth nativo
Route::middleware('auth')->group(function () {
    Route::get('/dashboard', 'DashboardController@show');
});

// 2. Implementa 2FA con Laravel Fortify
composer require laravel/fortify

// 3. Rate Limiting contra fuerza bruta
Route::middleware('throttle:5,1')->group(function () {
    Route::post('/login', 'AuthController@login');
});

// 4. Hashing seguro de contraseñas
use Illuminate\Support\Facades\Hash;

// Hash en registro
$user->password = Hash::make($request->password);

// Verificar en login
if (Hash::check($request->password, $user->password)) {
    // Login correcto
}
```

**Mejora de hashing (config/hashing.php):**
```php
'driver' => 'bcrypt', // O 'argon2id' para mayor seguridad
'bcrypt' => [
    'rounds' => 12, // Aumenta a 12 para mayor seguridad
],
```

---

### A03:2021 - Sensitive Data Exposure (Exposición de Datos)

**¿Qué es?**
Información sensible expuesta por error (passwords, tokens, API keys).

**Prevención:**

```php
// 1. NUNCA debuguear en producción
// .env
APP_DEBUG=false
APP_ENV=production

// 2. Encripta datos sensibles
use Illuminate\Support\Facades\Crypt;

// Encriptar
$encrypted = Crypt::encryptString($apiKey);

// Desencriptar
$apiKey = Crypt::decryptString($encrypted);

// 3. Usa HTTPS obligatorio
// En middleware
class ForceHttps {
    public function handle($request, Closure $next) {
        if (!$request->secure() && config('app.env') === 'production') {
            return redirect()->secure($request->getRequestUri());
        }
        return $next($request);
    }
}

// 4. Asegura cookies
// config/session.php
'secure' => true,      // Solo HTTPS
'http_only' => true,   // No accesible desde JS
'same_site' => 'Lax',  // CSRF protection
```

---

### A05:2021 - Broken Access Control (Control de Acceso Roto)

**¿Qué es?**
Usuario accede a recursos que no le pertenecen.

**Solución con Policies:**

```php
// Crear Policy
php artisan make:policy PostPolicy --model=Post

// app/Policies/PostPolicy.php
class PostPolicy {
    public function update(User $user, Post $post) {
        return $user->id === $post->user_id;
    }
    
    public function delete(User $user, Post $post) {
        return $user->id === $post->user_id;
    }
}

// En Controller
$this->authorize('update', $post);
$post->update($request->validated());

// En Blade
@can('delete', $post)
    <form action="/posts/{{ $post->id }}" method="POST">
        @method('DELETE')
        @csrf
        <button type="submit">Eliminar</button>
    </form>
@endcan
```

---

### A07:2021 - Cross-Site Scripting (XSS)

Ver sección completa: [XSS](#xss)

### A08:2021 - Insecure Deserialization

**Prevención:**
```php
// ❌ NUNCA hagas esto
$data = unserialize($userInput);

// ✅ USA JSON
$data = json_decode($userInput, true);

// ✅ O valida antes
if (!$data = json_decode($userInput, true)) {
    return response()->json(['error' => 'Invalid data'], 400);
}
```

---

## 🔑 AUTENTICACIÓN Y AUTORIZACIÓN {#autenticación}

### Configuración Base

```php
// app/Models/User.php
namespace App\Models;

use Illuminate\Foundation\Auth\User as Authenticatable;
use Illuminate\Support\Facades\Hash;

class User extends Authenticatable {
    protected $fillable = ['name', 'email', 'password'];
    protected $hidden = ['password', 'remember_token'];
    
    public function setPasswordAttribute($value) {
        $this->attributes['password'] = Hash::make($value);
    }
}

// app/Http/Controllers/AuthController.php
class AuthController extends Controller {
    
    // Registro
    public function register(Request $request) {
        $validated = $request->validate([
            'name' => 'required|string|max:255',
            'email' => 'required|email|unique:users|max:255',
            'password' => 'required|string|min:8|confirmed',
        ]);
        
        User::create($validated);
        
        return response()->json(['message' => 'Registered successfully'], 201);
    }
    
    // Login
    public function login(Request $request) {
        $validated = $request->validate([
            'email' => 'required|email',
            'password' => 'required|string|min:8',
        ]);
        
        if (!Auth::attempt($validated)) {
            return response()->json(['error' => 'Invalid credentials'], 401);
        }
        
        return response()->json([
            'token' => $request->user()->createToken('api')->plainTextToken,
        ]);
    }
    
    // Logout
    public function logout(Request $request) {
        $request->user()->tokens()->delete();
        return response()->json(['message' => 'Logged out']);
    }
}
```

---

## 🔒 ENCRIPTACIÓN Y HASHING {#encriptación}

### Password Hashing

```php
use Illuminate\Support\Facades\Hash;

// Hashar contraseña
$hashed = Hash::make($password);

// Verificar contraseña
if (Hash::check($inputPassword, $hashedPassword)) {
    // Correcto
}

// Verificar si necesita rehashing
if (Hash::needsRehash($hashedPassword)) {
    $user->password = Hash::make($newPassword);
    $user->save();
}
```

### Data Encryption

```php
use Illuminate\Support\Facades\Crypt;

// Encriptar string
$encrypted = Crypt::encryptString('secret data');

// Desencriptar
$decrypted = Crypt::decryptString($encrypted);

// Encriptar en modelo
class User extends Model {
    protected $casts = [
        'api_key' => 'encrypted',
        'phone' => 'encrypted',
    ];
}

// Usar
$user->api_key = 'secret-key'; // Se encripta automáticamente
$user->save();
echo $user->api_key; // Se desencripta automáticamente
```

---

## 🗄️ SQL INJECTION Y BASES DE DATOS {#sql-injection}

### Query Builder (Recomendado)

```php
// ✅ SEGURO
$users = DB::table('users')
    ->where('email', $email)
    ->where('status', 'active')
    ->get();

// ✅ SEGURO - Con bindeos
$user = DB::table('users')
    ->whereRaw('email = ? AND status = ?', [$email, 'active'])
    ->first();

// ✅ SEGURO - Insert
DB::table('users')->insert([
    'name' => $request->name,
    'email' => $request->email,
]);

// ✅ SEGURO - Update
DB::table('users')
    ->where('id', $userId)
    ->update(['email' => $newEmail]);
```

### Eloquent ORM (Lo Mejor)

```php
// ✅ SUPER SEGURO
$user = User::where('email', $email)->first();

$users = User::where('status', 'active')
    ->where('created_at', '>', now()->subMonth())
    ->get();

// Update
$user->update(['email' => $newEmail]);

// Delete
$user->delete();
```

---

## 🎨 XSS - Cross-Site Scripting {#xss}

### Escaping en Blade

```blade
<!-- ✅ SEGURO - Escapa HTML -->
<p>{{ $user->name }}</p>
<p>{{ htmlspecialchars($user->bio, ENT_QUOTES, 'UTF-8') }}</p>

<!-- ❌ PELIGROSO - NO ESCAPES HTML -->
<!-- Nunca hagas: {!! $untrustedData !!} -->

<!-- ✅ SOLO con HTML de confianza -->
{!! $trustedHtmlContent !!}
```

### Escaping en JavaScript

```php
// En Controller
$data = [
    'name' => 'John',
    'email' => 'john@example.com'
];

return view('profile', ['data' => json_encode($data)]);
```

```blade
<!-- En Blade -->
<script>
  const user = {!! json_encode($data) !!};
  console.log(user.name);
</script>
```

### CSP Headers (Content Security Policy)

```php
// Middleware
class SetCspHeader {
    public function handle($request, Closure $next) {
        $response = $next($request);
        
        $response->header(
            'Content-Security-Policy',
            "default-src 'self'; " .
            "script-src 'self' https://cdn.example.com; " .
            "style-src 'self' 'unsafe-inline'; " .
            "img-src 'self' data: https:; " .
            "font-src 'self' data:"
        );
        
        return $response;
    }
}
```

---

## 🛡️ CSRF PROTECTION {#csrf}

### En Formularios

```blade
<!-- En todo formulario POST/PUT/PATCH/DELETE -->
<form method="POST" action="/posts">
    @csrf
    <input type="text" name="title" required>
    <button type="submit">Crear Post</button>
</form>
```

### En AJAX

```javascript
// Método 1: Meta tag
<meta name="csrf-token" content="{{ csrf_token() }}">

// JavaScript
$.ajaxSetup({
    headers: {
        'X-CSRF-TOKEN': $('meta[name="csrf-token"]').attr('content')
    }
});

$.post('/api/posts', {
    title: 'New Post',
    content: 'Content here'
});

// Método 2: Token en Body
fetch('/api/posts', {
    method: 'POST',
    headers: {
        'X-CSRF-TOKEN': document.querySelector('meta[name="csrf-token"]').content,
        'Content-Type': 'application/json',
    },
    body: JSON.stringify({ title: 'New Post' })
});
```

### Exclusiones (Si Necesitas)

```php
// app/Http/Middleware/VerifyCsrfToken.php
class VerifyCsrfToken extends Middleware {
    protected $except = [
        'api/webhooks/*',
        'external-service/*',
    ];
}
```

---

## 📁 CARGA DE ARCHIVOS SEGURA {#file-upload}

### Validación Básica

```php
$request->validate([
    'file' => 'required|file|mimes:jpg,jpeg,png,pdf|max:2048',
]);

// Mimes disponibles
'mimes:jpg,jpeg,png,gif,pdf,doc,docx,xls,xlsx'

// O extensiones
'extensions:jpg,png,pdf'

// Tamaño máximo (en KB)
'max:2048' // 2 MB
```

### Almacenamiento Seguro

```php
// ✅ SEGURO - Fuera de web root
$path = $request->file('file')->store('private', 'local');
// Guarda en storage/app/private/

// ✅ SEGURO - Renombra archivo
$file = $request->file('document');
$name = time() . '_' . $file->getClientOriginalName();
$path = $file->storeAs('documents', $name, 'private');

// ✅ SEGURO - Sirve archivo desde controlador
return response()->download(storage_path('app/private/' . $path));

// ❌ NUNCA guardes en /public directamente
```

### Escaneo de Virus con ClamAV

```bash
# Instalación
composer require sunspikes/clamav-validator

# En servidor (Ubuntu)
sudo apt-get install clamav clamav-daemon
sudo freshclam
sudo systemctl start clamav-daemon
```

```php
// En validación
$request->validate([
    'file' => 'required|file|mimes:pdf,jpg,png|clamav',
]);

// O manual
use Sunspikes\ClamavValidator\ClamavValidator;

$clamav = new ClamavValidator();
if ($clamav->isInfected($file->getRealPath())) {
    return response()->json(['error' => 'File contains virus'], 422);
}
```

---

## 🔌 API SECURITY (JWT/OAuth2) {#api-security}

### Instalación Laravel Passport

```bash
composer require laravel/passport
php artisan migrate
php artisan passport:install
```

### Configuración

```php
// app/Models/User.php
use Laravel\Passport\HasApiTokens;

class User extends Authenticatable {
    use HasApiTokens;
}

// app/Providers/AuthServiceProvider.php
public function boot() {
    $this->registerPolicies();
    Passport::routes();
}

// config/auth.php
'guards' => [
    'api' => [
        'driver' => 'passport',
        'provider' => 'users',
    ],
],
```

### Rutas Protegidas

```php
// routes/api.php
Route::middleware('auth:api')->group(function () {
    Route::get('/user', fn($request) => $request->user());
    Route::post('/posts', 'PostController@store');
    Route::put('/posts/{post}', 'PostController@update');
});
```

### Generar Tokens

```php
// En Controller de Login
public function login(Request $request) {
    $validated = $request->validate([
        'email' => 'required|email',
        'password' => 'required|min:8',
    ]);
    
    if (!Auth::attempt($validated)) {
        return response()->json(['error' => 'Invalid credentials'], 401);
    }
    
    $user = Auth::user();
    
    return response()->json([
        'access_token' => $user->createToken('API Token')->accessToken,
        'token_type' => 'Bearer',
        'expires_in' => now()->addHours(24),
    ]);
}
```

### Uso en Requests

```javascript
// JavaScript/Vue
const token = localStorage.getItem('access_token');

fetch('/api/user', {
    headers: {
        'Authorization': `Bearer ${token}`,
        'Accept': 'application/json',
    }
}).then(r => r.json())
  .then(data => console.log(data));
```

### JWT Alternativa (tymon/jwt-auth)

```bash
composer require tymon/jwt-auth
php artisan vendor:publish --provider="Tymon\JWTAuth\Providers\LaravelServiceProvider"
php artisan jwt:secret
```

```php
// config/auth.php
'guards' => [
    'api' => [
        'driver' => 'jwt',
        'provider' => 'users',
    ],
],

// Controller
public function login(Request $request) {
    $credentials = $request->validate([
        'email' => 'required|email',
        'password' => 'required|min:8',
    ]);
    
    if (!$token = auth('api')->attempt($credentials)) {
        return response()->json(['error' => 'Unauthorized'], 401);
    }
    
    return response()->json([
        'access_token' => $token,
        'token_type' => 'Bearer',
        'expires_in' => auth('api')->factory()->getTTL() * 60
    ]);
}
```

---

## 📡 HTTP HEADERS DE SEGURIDAD {#http-headers}

### Middleware Centralizado

```php
// app/Http/Middleware/SecurityHeaders.php
namespace App\Http\Middleware;

use Closure;

class SecurityHeaders {
    public function handle($request, Closure $next) {
        $response = $next($request);
        
        // HSTS - Força HTTPS
        $response->header('Strict-Transport-Security', 'max-age=31536000; includeSubDomains; preload');
        
        // XSS Protection
        $response->header('X-XSS-Protection', '1; mode=block');
        $response->header('X-Content-Type-Options', 'nosniff');
        
        // Clickjacking
        $response->header('X-Frame-Options', 'DENY');
        
        // Referrer Policy
        $response->header('Referrer-Policy', 'strict-origin-when-cross-origin');
        
        // CSP
        $response->header('Content-Security-Policy', 
            "default-src 'self'; " .
            "script-src 'self' https://cdn.example.com; " .
            "style-src 'self' 'unsafe-inline'; " .
            "img-src 'self' data: https:; " .
            "font-src 'self'; " .
            "connect-src 'self' https://api.example.com"
        );
        
        // Permisos Features
        $response->header('Permissions-Policy', 
            'accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()'
        );
        
        return $response;
    }
}

// app/Http/Kernel.php
protected $middleware = [
    // ...
    \App\Http\Middleware\SecurityHeaders::class,
];
```

### CORS Configuración

```bash
composer require fruitcake/laravel-cors
php artisan vendor:publish --tag cors
```

```php
// config/cors.php
'allowed_origins' => ['https://yourdomain.com', 'https://app.yourdomain.com'],
'allowed_methods' => ['*'],
'allowed_headers' => ['*'],
'exposed_headers' => ['*'],
'max_age' => 0,
'supports_credentials' => true,
```

---

## 🚨 WAF Y DDOS PROTECTION {#waf-ddos}

### Rate Limiting

```php
// routes/api.php
Route::middleware('throttle:60,1')->group(function () {
    Route::get('/posts', 'PostController@index');
});

// Throttle más estricto para login
Route::middleware('throttle:5,1')->group(function () {
    Route::post('/login', 'AuthController@login');
});

// Personalizado
Route::middleware('throttle:1000,60')->group(function () {
    // 1000 requests por 60 minutos
});
```

### Cloudflare Configuración

```
1. Ir a Cloudflare.com
2. Añadir dominio
3. Cambiar nameservers en registrador
4. En Cloudflare:
   - Security → WAF Rules (habilitar)
   - Security → DDoS Protection (siempre activo)
   - Security → Bots (habilitar)
   - Page Rules → Cache Level (Cache Everything)
```

### Detección Manual de Ataques

```php
// Middleware para monitoreo
class DetectSuspiciousActivity {
    public function handle($request, Closure $next) {
        $ip = $request->ip();
        $failedAttempts = cache()->get("login_attempts_{$ip}", 0);
        
        if ($failedAttempts > 10) {
            return response()->json(['error' => 'Too many attempts'], 429);
        }
        
        return $next($request);
    }
}

// Log suspicious activity
Log::warning('Potential attack detected', [
    'ip' => $request->ip(),
    'url' => $request->url(),
    'user_agent' => $request->header('User-Agent'),
]);
```

---

## 🔍 ESCANEO DE VULNERABILIDADES {#vulnerability-scanning}

### Composer Audit

```bash
# Escaneo de dependencias vulnerables
composer audit

# Instalar security checker alternativo
composer require --dev enlightn/security-checker

# Ejecutar
php artisan security:check
```

### Static Analysis

```bash
# PhpStan - Análisis estático
composer require --dev phpstan/phpstan phpstan/phpstan-laravel

# Ejecutar
./vendor/bin/phpstan analyse

# PHPStan config (phpstan.neon)
includes:
  - vendor/phpstan/phpstan-laravel/extension.neon

parameters:
  level: 5
  paths:
    - app
    - routes
```

### Code Sniffer

```bash
composer require --dev squizlabs/php_codesniffer

./vendor/bin/phpcs app/
./vendor/bin/phpcbf app/  # Auto-fix
```

### Testing de Seguridad

```php
// Feature test
class SecurityTest extends TestCase {
    
    public function test_sql_injection_protection() {
        $response = $this->get('/api/users?email=' . urlencode("' OR 1=1"));
        $this->assertTrue($response->status() === 404 || count($response->json()) === 0);
    }
    
    public function test_xss_protection() {
        $payload = '<script>alert("XSS")</script>';
        $response = $this->post('/posts', ['title' => $payload]);
        $this->assertStringNotContainsString('<script>', $response->getContent());
    }
    
    public function test_csrf_protection() {
        $response = $this->post('/posts', ['title' => 'Test']);
        $this->assertEquals(419, $response->status());
    }
    
    public function test_authentication_required() {
        $response = $this->get('/api/admin/users');
        $this->assertEquals(401, $response->status());
    }
    
    public function test_rate_limiting() {
        for ($i = 0; $i < 10; $i++) {
            $this->post('/login', ['email' => 'test@test.com', 'password' => 'wrong']);
        }
        $response = $this->post('/login', ['email' => 'test@test.com', 'password' => 'wrong']);
        $this->assertEquals(429, $response->status());
    }
}
```

---

## ✅ CHECKLIST COMPLETO DE SEGURIDAD {#checklist}

### Configuración (.env)
- [ ] `APP_DEBUG=false`
- [ ] `APP_ENV=production`
- [ ] `APP_URL=https://yourdomain.com`
- [ ] `.env` no está en repositorio (`.gitignore`)

### Base de Datos
- [ ] Usar Eloquent ORM o Query Builder con parametrización
- [ ] Nunca concatenar SQL con variables
- [ ] `$fillable` definido en modelos (Mass Assignment)
- [ ] `$hidden` contiene fields sensibles (passwords, tokens)

### Autenticación
- [ ] Contraseñas hasheadas con bcrypt/argon2
- [ ] HTTPS enforced en toda la aplicación
- [ ] Rate limiting en login (5 intentos/minuto)
- [ ] 2FA habilitado (Fortify/authy)

### Validación
- [ ] Todos los inputs validados
- [ ] File uploads con mimes y max size
- [ ] CSRF token en todos los forms (`@csrf`)

### API
- [ ] JWT/OAuth2 configurado
- [ ] Tokens con expiración (< 1 hora)
- [ ] Refresh tokens implementados

### Headers HTTP
- [ ] HSTS habilitado
- [ ] CSP configurado
- [ ] X-Frame-Options: DENY
- [ ] X-Content-Type-Options: nosniff

### Logs y Monitoreo
- [ ] Logs de seguridad habilitados
- [ ] Intentos fallidos de login registrados
- [ ] Acceso a recursos sensibles logged
- [ ] Logs rotando (no infinitos)

### Dependencias
- [ ] `composer audit` sin vulnerabilidades
- [ ] `composer update` regularmente
- [ ] GitHub Dependabot/GitLab scanning habilitado

### Archivos
- [ ] `/storage` fuera de web root
- [ ] `.env` no accesible vía web
- [ ] Permisos de carpetas correos (no 777)
- [ ] `/vendor` no en web root

### Servidor
- [ ] HTTPS con certificado SSL válido
- [ ] WAF (Cloudflare) activo
- [ ] Backups automáticos
- [ ] Firewall configurado

---

## 🎓 RECURSOS RECOMENDADOS

### Documentación Oficial
- [Laravel Security Docs](https://laravel.com/docs/security)
- [OWASP Top 10](https://owasp.org/Top10/)
- [Laravel Passport](https://laravel.com/docs/passport)
- [Laravel Fortify (2FA)](https://laravel.com/docs/fortify)

### Herramientas
- [Composer Audit](https://getcomposer.org/doc/03-cli.md#audit)
- [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/)
- [Snyk](https://snyk.io)
- [Cloudflare WAF](https://www.cloudflare.com/waf/)

### Paquetes Recomendados
- `spatie/laravel-permission` - Roles y permisos
- `laravel/fortify` - 2FA y autenticación
- `laravel/passport` - OAuth2 / JWT
- `barryvdh/laravel-cors` - CORS
- `sunspikes/clamav-validator` - Virus scanning

---

## 🚀 IMPLEMENTACIÓN RÁPIDA

```bash
# 1. Crear proyecto seguro
laravel new myapp --auth

# 2. Instalar seguridad
composer require laravel/fortify laravel/passport spatie/laravel-permission

# 3. Publicar configuraciones
php artisan vendor:publish --provider="Laravel\Fortify\FortifyServiceProvider"
php artisan passport:install

# 4. Ejecutar migraciones
php artisan migrate

# 5. Revisar vulnerabilidades
composer audit

# 6. Desplegar con HTTPS
# (Usar Cloudflare o Let's Encrypt)
```

---

**Última Actualización:** 2026-05-20  
**Versión:** 1.0 (COMPLETO)  
**Compatibilidad:** Laravel 10+ | PHP 8.1+