# MediSeguro — Sistema SGSI
## Requisitos
- Python 3.8+
- VS Code (recomendado)

## Cómo ejecutar

```bash
# 1. Instalar dependencias
pip install -r requirements.txt

# 2. Ejecutar el servidor
python app.py

# 3. Abrir en el navegador
http://localhost:5000
```

## Credenciales de prueba

| Usuario     | Contraseña  | Rol       | Horario     |
|-------------|-------------|-----------|-------------|
| admin       | Admin2026!  | Admin     | 08:00–20:00 |
| dr.garcia   | Med@2026    | Médico    | 07:00–19:00 |
| dr.lopez    | Lopez#123   | Médico    | 07:00–19:00 |

## Estructura del proyecto

```
mediseguro/
├── app.py                  # Backend Flask (rutas, lógica, cifrado)
├── requirements.txt
├── data/                   # Se crea automáticamente
│   ├── events.json         # Log de eventos
│   ├── messages.json       # Mensajes cifrados
│   └── failed_attempts.json
└── templates/
    ├── login.html          # Pantalla de login
    ├── admin.html          # Panel administrador
    └── medico.html         # Panel médico
```

## Módulos implementados

### Admin
- Control de accesos (RBAC, bloqueo de cuentas, desbloqueo)
- Accesos sospechosos (fuerza bruta, horarios no permitidos)
- Registro de eventos con filtros por tipo
- Controles SGSI con referencia a ISO 27001

### Médico
- Envío de mensajes cifrados (XOR + SHA-256)
- Verificación de integridad por mensaje
- Bandeja con historial persistente entre sesiones
