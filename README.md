# Login seguro con Flask y reCAPTCHA

Este proyecto implementa un inicio de sesión completo con buenas prácticas de seguridad:

- Validación de email y contraseña fuerte.
- CAPTCHA con Google reCAPTCHA.
- Protectión contra intentos de fuerza bruta con bloqueo de cuenta.
- Hashing de contraseñas seguro con `werkzeug.security`.
- CSRF protegido con `Flask-WTF`.
- Sesiones seguras con cookies `HttpOnly` y `SameSite=Lax`.

## Requisitos

- Python 3.11+
- pip

## Instalación

1. Instala dependencias:
   ```powershell
   python -m pip install -r requirements.txt
   ```

2. Copia `.env.example` a `.env` y ajusta las claves:
   ```powershell
   Copy-Item .env.example .env
   ```

3. Ejecuta la aplicación desde el directorio del proyecto:
   ```powershell
   python app.py
   ```

   O bien, usa el script de inicio para activar el entorno virtual local automáticamente:
   ```powershell
   .\run.ps1
   ```

   En Windows CMD:
   ```bat
   run.bat
   ```

4. Abre en el navegador:
   ```text
   http://127.0.0.1:5000
   ```

## Usuario de ejemplo

- admin@example.com / Admin#2026Segura

## Notas de seguridad

- En producción, actualiza `FLASK_SECRET_KEY` con un valor seguro y exclusivo.
- Configura `SESSION_COOKIE_SECURE=True` cuando uses HTTPS.
- Reemplaza las claves de reCAPTCHA de prueba por tus propias claves.
