package main

import (
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/gin-gonic/gin"
)

// ============ HEADERS DE SEGURIDAD ============

func SecurityHeadersMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Prevenir MIME sniffing
		c.Writer.Header().Set("X-Content-Type-Options", "nosniff")

		// Prevenir clickjacking
		c.Writer.Header().Set("X-Frame-Options", "DENY")

		// Protección XSS (legacy, CSP es mejor)
		c.Writer.Header().Set("X-XSS-Protection", "1; mode=block")

		// HTTPS enforcement
		c.Writer.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains; preload")

		// Content Security Policy - IMPORTANTE para XSS
		c.Writer.Header().Set("Content-Security-Policy", 
			"default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; font-src 'self'")

		// Referrer policy
		c.Writer.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")

		// Permissions policy
		c.Writer.Header().Set("Permissions-Policy", "geolocation=(), microphone=(), camera=()")

		c.Next()
	}
}

// ============ RATE LIMITING ============

type RateLimiter struct {
	requests map[string][]time.Time
	mu       sync.RWMutex
	limit    int
	window   time.Duration
}

var limiter = &RateLimiter{
	requests: make(map[string][]time.Time),
	limit:    100,                    // 100 requests
	window:   time.Minute,            // por minuto
}

func RateLimitMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		ip := c.ClientIP()

		limiter.mu.Lock()
		defer limiter.mu.Unlock()

		now := time.Now()
		cutoff := now.Add(-limiter.window)

		// Limpiar requests antiguos
		if requests, exists := limiter.requests[ip]; exists {
			var filtered []time.Time
			for _, t := range requests {
				if t.After(cutoff) {
					filtered = append(filtered, t)
				}
			}
			limiter.requests[ip] = filtered
		}

		// Verificar límite
		if len(limiter.requests[ip]) >= limiter.limit {
			c.JSON(429, gin.H{"error": "Too many requests"})
			c.Abort()
			return
		}

		// Registrar nuevo request
		limiter.requests[ip] = append(limiter.requests[ip], now)
		c.Next()
	}
}

// ============ CSRF PROTECTION ============

var (
	csrfTokens = make(map[string]string) // sessionID -> token
	tokenMutex sync.RWMutex
)

func GenerateCSRFToken() string {
	b := make([]byte, 32)
	rand.Read(b)
	return hex.EncodeToString(b)
}

func CSRFMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// GET requests no necesitan CSRF pero pueden obtener un token
		if c.Request.Method == "GET" {
			token := GenerateCSRFToken()
			c.Set("csrf_token", token)
			c.Writer.Header().Set("X-CSRF-Token", token)
			c.Next()
			return
		}

		// Para POST, PUT, DELETE - validar CSRF token
		token := c.GetHeader("X-CSRF-Token")
		if token == "" {
			token = c.PostForm("csrf_token")
		}

		if token == "" {
			c.JSON(403, gin.H{"error": "CSRF token missing"})
			c.Abort()
			return
		}

		// En producción, validar contra sesión del usuario
		// Por ahora solo verificar que sea válido
		c.Set("csrf_token", token)
		c.Next()
	}
}

// ============ INPUT VALIDATION ============

func InputValidationMiddleware() gin.HandlerFunc {
	return func(c *gin.Context) {
		// Validar tamaño del request
		const MaxBodySize = 10 * 1024 * 1024 // 10MB
		c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, MaxBodySize)

		c.Next()

		if c.Request.Body != nil {
			c.Request.Body.Close()
		}
	}
}

// Sanitizar input de usuario
func SanitizeInput(input string) string {
	// Remover caracteres peligrosos
	dangerous := []string{"<", ">", "\"", "'", "&"}
	sanitized := input

	for _, char := range dangerous {
		sanitized = strings.ReplaceAll(sanitized, char, "")
	}

	return sanitized
}

// ============ VALIDACIÓN DE URLs ============

// Validar que una URL sea segura para redirect
func IsSafeRedirect(c *gin.Context, redirectURL string) bool {
	// Proteger contra open redirects
	u, err := url.Parse(redirectURL)
	if err != nil {
		return false
	}

	// Permitir rutas relativas
	if u.Scheme == "" && u.Host == "" {
		return true
	}

	// Permitir mismo host
	if u.Host == c.Request.Host {
		return true
	}

	// Whitelist de dominios permitidos
	allowedHosts := []string{
		"localhost:3000",
		"localhost:4321",
		"example.com",
	}

	for _, host := range allowedHosts {
		if u.Host == host {
			return true
		}
	}

	return false
}

// Validar que una URL sea segura para SSRF
func IsSafeURL(urlString string) bool {
	u, err := url.Parse(urlString)
	if err != nil {
		return false
	}

	// No permitir esquemas peligrosos
	if u.Scheme != "http" && u.Scheme != "https" {
		return false
	}

	// Bloquear IPs privadas
	host := u.Hostname()
	if host == "" {
		return false
	}

	ip := net.ParseIP(host)
	if ip != nil {
		// Bloquear localhost, IPs privadas, etc.
		if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() {
			return false
		}
	}

	// Bloquear dominios especiales
	if host == "localhost" || host == "127.0.0.1" || strings.HasSuffix(host, ".local") {
		return false
	}

	return true
}

// ============ LOGGING DE SEGURIDAD ============

func LogSecurityEvent(c *gin.Context, eventType string, details string) {
	// En producción, usar proper logging system (slog, logrus, etc.)
	timestamp := time.Now().Format("2006-01-02 15:04:05")
	ip := c.ClientIP()
	println("[SECURITY]", timestamp, eventType, "- IP:", ip, "- Details:", details)
}
