package main

import (
	"net/http"
	"time"

	"github.com/gin-contrib/cors"
	"github.com/gin-gonic/gin"
)

func main() {
	router := gin.Default()

	// ============ MIDDLEWARES DE SEGURIDAD ============

	// Headers de seguridad
	router.Use(SecurityHeadersMiddleware())

	// Rate limiting
	router.Use(RateLimitMiddleware())

	// CSRF Protection
	router.Use(CSRFMiddleware())

	// CORS - Configurar correctamente para producción
	router.Use(cors.New(cors.Config{
		AllowOrigins:     []string{"http://localhost:3000", "http://localhost:4321"}, // Actualizar en producción
		AllowMethods:     []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		AllowHeaders:     []string{"Content-Type", "Authorization", "X-CSRF-Token"},
		ExposeHeaders:    []string{"Content-Length"},
		AllowCredentials: true,
		MaxAge:           12 * time.Hour,
	}))

	// Input validation middleware
	router.Use(InputValidationMiddleware())

	// ============ RUTAS ============

	// Health check
	router.GET("/health", func(c *gin.Context) {
		c.JSON(200, gin.H{"status": "ok"})
	})

	// Ejemplos de handlers seguros
	router.GET("/api/data", GetDataHandler)
	router.POST("/api/data", CreateDataHandler)
	router.GET("/api/redirect", RedirectHandler)

	// ============ INICIO DEL SERVIDOR ============

	// Configurar server con timeouts seguros
	server := &http.Server{
		Addr:         ":8080",
		Handler:      router,
		ReadTimeout:  15 * time.Second,
		WriteTimeout: 15 * time.Second,
		IdleTimeout:  60 * time.Second,
	}

	println("🚀 Servidor corriendo en http://localhost:8080")
	if err := server.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		panic(err)
	}
}

// ============ HANDLERS ============

// GetDataHandler - Obtener datos de forma segura
func GetDataHandler(c *gin.Context) {
	// Validar query parameters
	id := c.Query("id")
	if id == "" {
		c.JSON(400, gin.H{"error": "ID requerido"})
		return
	}

	// Los datos se escapan automáticamente en JSON
	c.JSON(200, gin.H{
		"data": "Información segura del usuario",
		"id":   id,
	})
}

// CreateDataHandler - Crear datos validando CSRF
func CreateDataHandler(c *gin.Context) {
	// El CSRF está validado por el middleware

	var input struct {
		Name  string `json:"name" binding:"required,max=100"`
		Email string `json:"email" binding:"required,email"`
	}

	if err := c.ShouldBindJSON(&input); err != nil {
		c.JSON(400, gin.H{"error": err.Error()})
		return
	}

	c.JSON(201, gin.H{
		"message": "Datos creados exitosamente",
		"data": gin.H{
			"name":  input.Name,
			"email": input.Email,
		},
	})
}

// RedirectHandler - Redirect seguro
func RedirectHandler(c *gin.Context) {
	redirectURL := c.Query("url")
	if redirectURL == "" {
		c.Redirect(302, "/")
		return
	}

	// Validar que el redirect sea seguro
	if !IsSafeRedirect(c, redirectURL) {
		c.JSON(400, gin.H{"error": "Redirect no permitido"})
		return
	}

	c.Redirect(302, redirectURL)
}
