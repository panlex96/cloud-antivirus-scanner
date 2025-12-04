import os
import hashlib
from flask import Flask, request, jsonify, render_template

# --- CONFIGURACIÓN BÁSICA DE FLASK ---
app = Flask(__name__)

# Configura un directorio temporal para guardar los archivos subidos
UPLOAD_FOLDER = 'uploads'
if not os.path.exists(UPLOAD_FOLDER):
    os.makedirs(UPLOAD_FOLDER)
app.config['UPLOAD_FOLDER'] = UPLOAD_FOLDER

# Límite de tamaño de archivo (10 MB, fundamental en hosting gratuitos)
app.config['MAX_CONTENT_LENGTH'] = 10 * 1024 * 1024 

# --- BASE DE DATOS DE FIRMAS ---
# Función para cargar la base de datos desde el archivo TXT
def load_malware_signatures():
    signatures = {}
    try:
        with open('malware_hashes.txt', 'r') as f:
            for line in f:
                if line.strip():
                    hash_value, name = line.strip().split(',', 1)
                    signatures[hash_value.lower()] = name.strip()
    except FileNotFoundError:
        print("ADVERTENCIA: Archivo malware_hashes.txt no encontrado. La detección por firma no funcionará.")
    return signatures

# Cargar las firmas al inicio de la aplicación
MALWARE_SIGNATURES = load_malware_signatures()
print(f"Firmas de malware cargadas: {len(MALWARE_SIGNATURES)}")


# --- FUNCIONES CENTRALES ---

def calcular_sha256(filepath):
    """Calcula el hash SHA-256 de un archivo en bloques."""
    sha256 = hashlib.sha256()
    buffer_size = 65536  # 64kb chunks

    try:
        with open(filepath, 'rb') as f:
            while True:
                data = f.read(buffer_size)
                if not data:
                    break
                sha256.update(data)
        return sha256.hexdigest().lower()
    except Exception as e:
        return f"ERROR_HASHING: {e}"


# --- RUTAS DE LA APLICACIÓN ---

# 1. Ruta para la página principal (Frontend)
@app.route('/')
def index():
    # Render_template buscará 'index.html' en una carpeta llamada 'templates'
    return render_template('index.html')

# 2. Ruta para el escaneo (Backend)
@app.route('/scan', methods=['POST'])
def scan_file():
    # 1. Verifica si se subió un archivo
    if 'file' not in request.files:
        return jsonify({'status': 'error', 'message': 'No se encontró el archivo en la petición.'}), 400

    uploaded_file = request.files['file']
    if uploaded_file.filename == '':
        return jsonify({'status': 'error', 'message': 'Archivo no seleccionado.'}), 400

    try:
        # 2. Guarda el archivo temporalmente en el servidor
        filename = uploaded_file.filename
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        uploaded_file.save(filepath)

        # 3. Calcula el hash
        file_hash = calcular_sha256(filepath)
        
        # 4. Limpia el archivo del servidor (¡MUY IMPORTANTE para la privacidad y espacio!)
        os.remove(filepath)
        
        if file_hash.startswith("ERROR"):
            return jsonify({'status': 'error', 'message': f"Error al calcular hash: {file_hash}"}), 500

        # 5. Comprueba el hash en la base de datos
        if file_hash in MALWARE_SIGNATURES:
            return jsonify({
                'status': 'infected',
                'hash': file_hash,
                'malware_name': MALWARE_SIGNATURES[file_hash],
                'message': '¡Malware detectado! Coincidencia de firma.'
            })
        else:
            return jsonify({
                'status': 'clean',
                'hash': file_hash,
                'message': 'Archivo limpio. No se encontraron firmas conocidas.'
            })

    except Exception as e:
        # En caso de cualquier error (ej. archivo demasiado grande)
        return jsonify({'status': 'error', 'message': f'Error interno del servidor: {str(e)}'}), 500


if __name__ == '__main__':
    # Ejecuta el servidor de Flask en modo desarrollo (se reinicia automáticamente)
    # Solo usar debug=True en desarrollo, no en producción.
    app.run(debug=True)