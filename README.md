# Política Chilena - Full Stack

Plataforma de análisis y seguimiento de la política chilena con enfoque en ciberseguridad.

## Stack Tecnológico

**Backend**: Go + Gin (máxima seguridad y performance)
**Frontend**: React + Vite + TypeScript (libertad de desarrollo + Three.js)

## Estructura del Proyecto

```
PoliticaChilena/
├── backend/          # Servidor Go + Gin
│   ├── main.go       # Punto de entrada
│   ├── security.go   # Funciones de seguridad
│   ├── go.mod        # Dependencias
│   └── SECURITY.md   # Guía de seguridad
├── frontend/         # React + Vite + TypeScript
│   ├── src/
│   │   ├── pages/          # Page components
│   │   ├── components/     # Componentes React
│   │   ├── visualizations/ # Three.js scenes
│   │   ├── utils/          # API y validación
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── index.html
│   ├── package.json
│   ├── vite.config.ts
│   └── SECURITY.md
└── README.md
```

## Setup Rápido

### Backend (Go + Gin)

```bash
cd backend

# Instalar dependencias
go mod tidy

# Ejecutar servidor
go run main.go

# El servidor corre en http://localhost:8080
```

### Frontend (React + Vite)

```bash
cd frontend

# Instalar dependencias
npm install

# Crear archivo .env.local
cp .env.local.example .env.local

# Desarrollo
npm run dev
# El frontend corre en http://localhost:5173

# Build producción
npm run build

# Preview build
npm run preview

# Verificar tipos
npm run type-check
```

## Características de Seguridad

### Backend
- ✅ Headers de seguridad (CSP, HSTS, X-Frame-Options, etc.)
- ✅ Rate limiting por IP
- ✅ CSRF protection
- ✅ CORS configurado correctamente
- ✅ Input validation
- ✅ Protection contra XSS, SSRF, Open Redirects
- ✅ Timeouts seguros en requests

### Frontend
- ✅ Sanitización de XSS
- ✅ Validación de input (email, URL, RUT, teléfono chileno)
- ✅ API calls seguros con timeouts
- ✅ SSRF prevention
- ✅ Type-safe con TypeScript

## Librerías Instaladas

### Frontend
- **React 18.2** - UI library
- **Vite 5** - Build tool (super rápido)
- **TypeScript** - Type safety
- **Axios** - HTTP client seguro
- **Three.js** - 3D visualizations

### Backend
- **Gin** - Web framework
- **CORS** - Cross-origin support
- **crypto/bcrypt** - Password hashing
- **golang.org/x/crypto** - Seguridad

## Endpoints API

### Health Check
```
GET /health
```

### Obtener Datos
```
GET /api/data?id=1
```

### Crear Datos
```
POST /api/data
Content-Type: application/json
X-CSRF-Token: <token>

{
  "name": "string",
  "email": "string"
}
```

## Variables de Entorno

### Frontend (.env.local)
```
VITE_API_URL=http://localhost:8080
```

## Utilidades Disponibles

### API (`@utils/api.ts`)
```typescript
import { apiGet, apiPost, apiPut, apiDelete, sanitizeString } from '@utils/api';

const response = await apiGet('/api/data');
if (response.error) {
  console.error(response.error);
} else {
  console.log(response.data);
}
```

### Validación (`@utils/validation.ts`)
```typescript
import { 
  isValidEmail, 
  isValidChileRUT, 
  isValidChilePhone,
  isSafeInput
} from '@utils/validation';

if (!isValidEmail(email)) {
  console.error('Email inválido');
}

if (!isValidChileRUT(rut)) {
  console.error('RUT inválido');
}
```

### Visualizaciones Three.js (`@visualizations/BaseScene.ts`)
```typescript
import { BaseScene, createNodeGeometry, createLine } from '@visualizations/BaseScene';

const container = document.getElementById('canvas');
const scene = new BaseScene(container);
scene.animate();
```

## Componentes Base

- `Layout` - Layout principal
- `Navigation` - Barra de navegación con tema
- `NetworkVisualizer` - Visualizador 3D con Three.js

## Guías de Seguridad

Consultar:
- [Backend SECURITY.md](backend/SECURITY.md)
- [Frontend SECURITY.md](frontend/SECURITY.md)

## Performance

- **Frontend**: Vite proporciona HMR (Hot Module Replacement) instantáneo
- **Backend**: Go compilado a binario nativo, máxima performance
- **Build**: Optimizado para producción con minificación

## Próximos Pasos

- [ ] Autenticación JWT
- [ ] Base de datos PostgreSQL
- [ ] Modelos de datos (políticos, proyectos, votaciones)
- [ ] Dashboard con gráficos avanzados
- [ ] Sistema de búsqueda full-text
- [ ] WebSocket para datos en tiempo real
- [ ] Testing (Jest + Go testing)
- [ ] CI/CD pipeline
- [ ] Docker setup

## Troubleshooting

### Puerto en uso
Frontend: `npm run dev -- --port 5174`
Backend: `go run main.go -port 3000`

### CORS errors
Verificar `cors.Config` en [backend/main.go](backend/main.go#L21)

### Module resolution errors
Verificar paths en [vite.config.ts](frontend/vite.config.ts#L22)

### TypeScript errors
```bash
npm run type-check
```

## Licencia

MIT

## Contacto

Para reportar vulnerabilidades de seguridad, crear un issue privado.
