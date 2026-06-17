# Guía de Seguridad - Servidor Go con Gin

## Vulnerabilidades Comunes y Protecciones

### 1. XSS (Cross-Site Scripting)

**Problema**: Inyección de scripts maliciosos en el DOM.

**Protecciones en Go/Gin**:
- Escaper HTML en respuestas
- Content Security Policy (CSP)
- Input validation

```go
// Usar html/template para auto-escape
import "html/template"

// Go escapa automáticamente en templates
data := map[string]string{
    "userInput": "<script>alert('xss')</script>",
}
// Se renderiza como: &lt;script&gt;alert(&#39;xss&#39;)&lt;/script&gt;
```

### 2. CSRF (Cross-Site Request Forgery)

**Problema**: Atacante hace que usuario realice acciones sin su consentimiento.

**Protecciones**:
- Tokens CSRF únicos por sesión
- Same-Site cookies
- Validación de Origin/Referer

```go
// Middleware CSRF
func CSRFMiddleware() gin.HandlerFunc {
    return func(c *gin.Context) {
        token := c.GetString("csrf_token")
        if c.Request.Method != "GET" && c.Request.Method != "HEAD" {
            formToken := c.PostForm("csrf_token")
            if token != formToken {
                c.AbortWithStatusJSON(403, gin.H{"error": "CSRF token invalid"})
                return
            }
        }
        c.Next()
    }
}
```

### 3. SQL Injection

**Problema**: Inyección de código SQL malicioso.

**Protecciones**:
- Usar prepared statements (parameterized queries)
- NUNCA concatenar strings en queries

```go
// ❌ MALO - VULNERABLE
query := "SELECT * FROM users WHERE id = " + userID

// ✅ BUENO - SEGURO
query := "SELECT * FROM users WHERE id = ?"
db.QueryRow(query, userID)
```

### 4. SSRF (Server-Side Request Forgery)

**Problema**: Servidor hace requests a URLs maliciosas internas.

**Protecciones**:
- Whitelist de URLs permitidas
- Validar URLs antes de hacer requests
- Bloquear IPs privadas

```go
func safeHTTPGet(urlString string) (*http.Response, error) {
    u, err := url.Parse(urlString)
    if err != nil {
        return nil, err
    }
    
    // Bloquear IPs privadas
    ip := net.ParseIP(u.Hostname())
    if ip.IsPrivate() || ip.IsLoopback() {
        return nil, errors.New("private IP not allowed")
    }
    
    return http.Get(urlString)
}
```

### 5. Open Redirects

**Problema**: Aplicación redirige a URLs maliciosas externas.

**Protecciones**:
- Validar que redirects sean a URLs internas
- Usar whitelist de dominios permitidos

```go
func safeRedirect(c *gin.Context, redirectURL string) {
    u, err := url.Parse(redirectURL)
    if err != nil {
        c.Redirect(302, "/")
        return
    }
    
    // Solo permitir rutas relativas o mismo dominio
    if u.Host != "" && u.Host != c.Request.Host {
        c.Redirect(302, "/")
        return
    }
    
    c.Redirect(302, redirectURL)
}
```

### 6. Fallos de Memoria

**Problema**: Buffer overflows, memory leaks, unsafe memory access.

**Protecciones**:
- Go tiene garbage collector automático
- Evitar `unsafe` package
- Validar tamaños de input

```go
// ❌ MALO - Unsafe
import "unsafe"
p := unsafe.Pointer(&x)

// ✅ BUENO - Usar tipos seguros
var slice []byte = make([]byte, 1024)

// Validar tamaños
const MaxUploadSize = 10 * 1024 * 1024 // 10MB
if fileSize > MaxUploadSize {
    c.AbortWithStatusJSON(400, gin.H{"error": "File too large"})
    return
}
```

### 7. Rate Limiting

**Problema**: Ataques de fuerza bruta, DoS.

**Protecciones**:
- Limitar requests por IP
- Usar middleware de rate limiting

```go
import "github.com/gin-contrib/ratelimit"

// Aplicar rate limit
store := ratelimit.InMemoryStore(&ratelimit.Rate{
    Limit: 100,
    Within: time.Minute,
})
router.Use(ratelimit.Middleware(store))
```

### 8. Autenticación y Autorización

**Protecciones**:
- Hash seguro de passwords (bcrypt)
- JWT tokens con expiración
- Validar permisos en cada endpoint

```go
import "golang.org/x/crypto/bcrypt"

// Hasear password
hashedPassword, _ := bcrypt.GenerateFromPassword([]byte(password), bcrypt.DefaultCost)

// Verificar password
err := bcrypt.CompareHashAndPassword(hashedPassword, []byte(inputPassword))
```

### 9. Headers de Seguridad

**Protecciones**:
- X-Content-Type-Options: nosniff
- X-Frame-Options: DENY
- Strict-Transport-Security
- Content-Security-Policy

```go
func SecurityHeadersMiddleware() gin.HandlerFunc {
    return func(c *gin.Context) {
        c.Writer.Header().Set("X-Content-Type-Options", "nosniff")
        c.Writer.Header().Set("X-Frame-Options", "DENY")
        c.Writer.Header().Set("X-XSS-Protection", "1; mode=block")
        c.Writer.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        c.Writer.Header().Set("Content-Security-Policy", "default-src 'self'")
        c.Next()
    }
}
```

### 10. HTTPS/TLS

**Protecciones**:
- Usar HTTPS en producción
- Certificados válidos (Let's Encrypt)
- Versiones seguras de TLS (1.2+)

```go
func main() {
    router := gin.Default()
    // En producción usar HTTPS
    router.RunTLS(":443", "cert.pem", "key.pem")
}
```

## Checklist de Seguridad

- [ ] Validar TODO input de usuario
- [ ] Usar prepared statements para SQL
- [ ] Hashear passwords con bcrypt
- [ ] Implementar rate limiting
- [ ] Añadir headers de seguridad
- [ ] Usar HTTPS en producción
- [ ] Implementar CSRF protection
- [ ] Validar URLs antes de redirects/requests
- [ ] Loguear intentos de ataque
- [ ] Actualizar dependencias regularmente
- [ ] Usar variables de entorno para secretos
- [ ] Implementar proper error handling
