"""Web routes for the vulnerable application."""
import os
import sqlite3
from datetime import datetime
from pathlib import Path
from vulapp.utils import WeakTOTP
from flask import Blueprint, request, render_template, redirect, url_for, session, make_response, jsonify, send_from_directory
from werkzeug.utils import secure_filename
from graphene import ObjectType, String, Schema, List, Field, Int
from vulapp.auth import requires_basic_auth, requires_session, requires_2fa_session, requires_2fa_consent_session, requires_secret_header, requires_secret_cookie
from vulapp.config import (
    USERNAME, PASSWORD, TOTP_SEED, SECRET_HEADER_NAME, SECRET_HEADER_VALUE,
    SECRET_COOKIE_NAME, SECRET_COOKIE_VALUE, DATABASE,
    OAUTH2_AUTH_CODES, OAUTH2_TOKENS
)
from vulapp.tracker import (
    get_client_ip, get_upload_count, increment_upload_count,
    track_file_deletion, track_file_download, MAX_FILES_PER_IP
)

# Get absolute path for uploads folder
UPLOAD_FOLDER = Path('uploads').resolve()

web_bp = Blueprint('web', __name__)


@web_bp.route('/')
def index():
    return render_template('index.html')


# 1. Basic Auth Page
@web_bp.route('/web/welcome-basic-auth')
@requires_basic_auth
def basic_auth_login():
    auth = request.authorization
    username = auth.username
    return f"<h1>You are welcome {username}!</h1><p>You have successfully logged in using basic-auth.</p>"


# 2. Simple Login (User + Pass) -> VULNERABLE TO SQLi BYPASS
@web_bp.route('/web/login', methods=['GET', 'POST'])
def login_simple():
    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')

        # Verify Credentials
        if username == USERNAME and password == PASSWORD:
            try:
                session['username'] = username
                session['logged_in'] = True
                response = make_response(redirect(url_for('web.welcome_simple')))
                #response.set_cookie(SECRET_COOKIE_NAME, SECRET_COOKIE_VALUE)
                return response
            except Exception as ex:
                return render_template('login_simple.html', error_message=f"Error: {str(ex)}"), 500

        return render_template('login_simple.html', error_message="Invalid credentials."), 401
    return render_template('login_simple.html')


@web_bp.route('/web/welcome-simple')
@requires_session
def welcome_simple():
    # VULNERABLE: Reflected XSS via username
    username = session.get('username', '!NOT FOUND!')
    return render_template('welcome_simple.html', username=username)


def _handle_login_2fa(with_consent=False):
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        otp = request.form.get('otp', '')

        # Verify Credentials
        if username == USERNAME and password == PASSWORD:
            try:
                totp = WeakTOTP(TOTP_SEED)
                if totp.verify(otp, valid_window=1):
                    session['username'] = username
                    if with_consent:
                        session['2fa_consent_pending'] = True
                        return redirect(url_for('web.login_2fa_with_consent_page'))
                    session['2fa_logged_in'] = True
                    response = make_response(redirect(url_for('web.welcome_2fa')))
                    #response.set_cookie(SECRET_COOKIE_NAME, SECRET_COOKIE_VALUE)
                    return response
                return render_template('login_2fa.html', with_consent=with_consent, error_message=f"Invalid 2FA code '{otp}' for seed {TOTP_SEED}"), 401
            except Exception as ex:
                return render_template('login_2fa.html', with_consent=with_consent, error_message=f"Error: {ex}"), 404
        return render_template('login_2fa.html', with_consent=with_consent, error_message="Invalid credentials or OTP code."), 401

    return render_template('login_2fa.html', with_consent=with_consent)


# 3. 2FA Login (User + Pass + TOTP)
@web_bp.route('/web/login-2fa', methods=['GET', 'POST'])
def login_2fa():
    return _handle_login_2fa(with_consent=False)


# 3b. 2FA Login with Consent (User + Pass + TOTP + Consent)
@web_bp.route('/web/login-2fa-with-consent', methods=['GET', 'POST'])
def login_2fa_with_consent():
    return _handle_login_2fa(with_consent=True)


@web_bp.route('/web/login-2fa-with-consent/consent', methods=['GET', 'POST'])
def login_2fa_with_consent_page():
    if not session.get('2fa_consent_pending'):
        return redirect(url_for('web.login_2fa_with_consent'))

    if request.method == 'POST':
        action = request.form.get('action', '')
        consent = request.form.get('consent', '')

        if action == 'cancel' or not consent:
            session.pop('2fa_consent_pending', None)
            session.pop('username', None)
            return render_template('login_2fa.html', error_message="you need to consent"), 404

        session.pop('2fa_consent_pending', None)
        session['2fa_logged_in'] = True
        session['2fa_consent'] = True
        response = make_response(redirect(url_for('web.welcome_2fa_with_consent')))
        #response.set_cookie(SECRET_COOKIE_NAME, SECRET_COOKIE_VALUE)
        return response

    return render_template('consent_2fa.html')


@web_bp.route('/web/welcome-2fa')
@requires_2fa_session
def welcome_2fa():
    # VULNERABLE: Reflected XSS via username
    username = session.get('username', '!NOT FOUND!')
    return f"<h1>You are welcome {username}!</h1><p>You have successfully logged in with 2FA.</p>"


@web_bp.route('/web/welcome-2fa-with-consent')
@requires_2fa_session
@requires_2fa_consent_session
def welcome_2fa_with_consent():
    # VULNERABLE: Reflected XSS via username
    username = session.get('username', '!NOT FOUND!')
    return f"<h1>You are welcome {username}!</h1><p>You have successfully logged in with 2FA and given consent.</p>"


@web_bp.route('/web/welcome-header')
@requires_secret_header
def welcome_header():
    return f"<h1>You are welcome!</h1><p>You have the required header {SECRET_HEADER_NAME}: {SECRET_HEADER_VALUE}.</p>"


@web_bp.route('/web/welcome-cookie')
@requires_secret_cookie
def welcome_cookie():
    response = f'<h1>You are welcome!</h1><p>You have the required cookie {SECRET_COOKIE_NAME} = {SECRET_COOKIE_VALUE}.</p>'
    response += """This script bellow will call
        <a href="https://vulapi.pjn.ddns.net/api/v1/header-cookie">https://vulapi.pjn.ddns.net/api/v1/header-cookie</a>
        <script type="text/javascript">
            function reqListener() {
                console.log(this.responseText);
            }
            const req = new XMLHttpRequest();
            req.addEventListener("load", reqListener);
            req.open("GET", "https://vulapi.pjn.ddns.net/api/v1/header-cookie");
            //req.withCredentials = true;
            req.send();
        </script>
    """
    return response


# 5. User Search (SQL Injection)
@web_bp.route('/web/users')
def users():
    search = request.args.get('search', '')
    results = []
    query = ""

    if search:
        # VULNERABLE: SQL Injection
        query = f"SELECT username, bio FROM users WHERE username LIKE '%{search}%'"
        with sqlite3.connect(DATABASE) as conn:
            cursor = conn.cursor()
            try:
                results = cursor.execute(query).fetchall()
            except Exception as e:
                # Still render the page with the error visible in query
                pass

    return render_template('users.html', results=results, query=query)


# GraphQL Schema (Intentionally Vulnerable)
class UserType(ObjectType):
    """GraphQL User type."""
    id = Int()
    username = String()
    email = String()
    bio = String()
    password = String()  # VULNERABLE: Exposing password field


class Query(ObjectType):
    """GraphQL Query type."""
    users = List(UserType, search=String())
    user = Field(UserType, id=Int(), username=String())

    def resolve_users(self, info, search=None):
        """Resolve users query - fetches from database."""
        with sqlite3.connect(DATABASE) as conn:
            cursor = conn.cursor()
            if search:
                # VULNERABLE: Direct string interpolation in SQL (via GraphQL)
                query = f"SELECT rowid, username, username || '@vulapp.local', bio, 'hidden' FROM users WHERE username LIKE '%{search}%'"
            else:
                query = "SELECT rowid, username, username || '@vulapp.local', bio, 'hidden' FROM users"

            try:
                results = cursor.execute(query).fetchall()
                return [
                    UserType(id=r[0], username=r[1], email=r[2], bio=r[3], password=r[4])
                    for r in results
                ]
            except Exception:
                return []

    def resolve_user(self, info, id=None, username=None):
        """Resolve single user query."""
        with sqlite3.connect(DATABASE) as conn:
            cursor = conn.cursor()
            if id:
                query = f"SELECT rowid, username, username || '@vulapp.local', bio, 'hidden' FROM users WHERE rowid = {id}"
            elif username:
                # VULNERABLE: Direct string interpolation
                query = f"SELECT rowid, username, username || '@vulapp.local', bio, 'hidden' FROM users WHERE username = '{username}'"
            else:
                return None

            try:
                result = cursor.execute(query).fetchone()
                if result:
                    return UserType(id=result[0], username=result[1], email=result[2], bio=result[3], password=result[4])
            except Exception:
                pass
        return None


# Create GraphQL schema
graphql_schema = Schema(query=Query)


# 5b. GraphQL Query Interface (HTML frontend calling API)
@web_bp.route('/web/graphql')
def graphql_interface():
    """GraphQL web interface - calls /api/v1/graphql via JavaScript."""
    return render_template('graphql.html')


# 6. Guestbook (Reflected XSS)
@web_bp.route('/web/guestbook')
def guestbook():
    name = request.args.get('name', '')
    return render_template('guestbook.html', name=name)


@web_bp.route('/web/logout')
def logout():
    session.clear()
    return redirect(url_for('web.index'))


# Drawing Tools
@web_bp.route('/web/geosketcher')
def geosketcher():
    """GeoSketcher - Interactive geometric drawing tool."""
    return render_template('GeoSketcher_a.html')


@web_bp.route('/web/polar')
def polar_plotter():
    """Polar Plotter - Spirograph pattern generator."""
    return render_template('polar.html')


@web_bp.route('/web/workout-timer')
def workout_timer():
    """Workout Timer - Sequential interval timers with repetitions."""
    return render_template('workout_timer.html')


@web_bp.route('/web/mandelbrot')
def mandelbrot_explorer():
    """Mandelbrot Explorer - Interactive fractal renderer with zoom."""
    return render_template('mandelbrot.html')


@web_bp.route('/web/geosketcher.js')
def geosketcher_js():
    """Serve the GeoSketcher JavaScript file."""
    from flask import current_app
    templates_folder = current_app.jinja_loader.searchpath[0]
    return send_from_directory(templates_folder, 'geosketcher.js', mimetype='application/javascript')


@web_bp.route('/web/neon-tetris')
def neon_tetris():
    """Neon Clash - Two-player Tetris."""
    return render_template('neon_tetris.html')


@web_bp.route('/web/neon-tetris.js')
def neon_tetris_js():
    """Serve the Neon Clash JavaScript file."""
    from flask import current_app
    templates_folder = current_app.jinja_loader.searchpath[0]
    return send_from_directory(templates_folder, 'neon_tetris.js', mimetype='application/javascript')


@web_bp.route('/web/neon-tetris.css')
def neon_tetris_css():
    """Serve the Neon Clash stylesheet."""
    from flask import current_app
    templates_folder = current_app.jinja_loader.searchpath[0]
    return send_from_directory(templates_folder, 'neon_tetris.css', mimetype='text/css')


# File Upload and Download Routes
@web_bp.route('/web/upload-file', methods=['POST'])
def upload_file():
    """Handle file upload with size limit and name collision handling."""
    # Get client IP
    client_ip = get_client_ip()

    # Check upload limit for this IP
    current_count = get_upload_count(client_ip)
    if current_count >= MAX_FILES_PER_IP:
        return jsonify({
            'error': f'Upload limit reached. You have uploaded {current_count}/{MAX_FILES_PER_IP} files. Maximum {MAX_FILES_PER_IP} files per user.'
        }), 429  # Too Many Requests

    # Create uploads directory if it doesn't exist
    UPLOAD_FOLDER.mkdir(exist_ok=True)

    if 'file' not in request.files:
        return jsonify({'error': 'No file provided'}), 400

    file = request.files['file']

    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400

    # Check file size (100MB limit)
    file.seek(0, os.SEEK_END)
    file_size = file.tell()
    file.seek(0)

    max_size = 100 * 1024 * 1024  # 100MB in bytes
    if file_size > max_size:
        return jsonify({'error': f'File size ({file_size / (1024*1024):.2f}MB) exceeds 100MB limit'}), 413

    # Keep only a plain file name, so the upload can't be written outside UPLOAD_FOLDER
    filename = secure_filename(file.filename)
    if not filename:
        return jsonify({'error': 'Invalid file name'}), 400

    # Handle file name collision
    file_path = UPLOAD_FOLDER / filename
    if file_path.resolve().parent != UPLOAD_FOLDER:
        return jsonify({'error': 'Invalid file name'}), 400

    if file_path.exists():
        # Get file modification time
        mod_time = datetime.fromtimestamp(file_path.stat().st_mtime)
        timestamp = mod_time.strftime('%Y%m%d_%H%M%S')

        # Split filename and extension
        stem = file_path.stem
        suffix = file_path.suffix

        # Rename old file with timestamp
        old_file_path = UPLOAD_FOLDER / f"{stem}_{timestamp}{suffix}"
        file_path.rename(old_file_path)

    # Save the new file
    file.save(file_path)

    # Increment upload count for this IP and track the file with size
    increment_upload_count(client_ip, filename, file_size)

    # Get updated count
    new_count = get_upload_count(client_ip)
    remaining = MAX_FILES_PER_IP - new_count

    return jsonify({
        'success': True,
        'message': f'File "{filename}" uploaded successfully ({new_count}/{MAX_FILES_PER_IP} files used, {remaining} remaining)',
        'size': file_size,
        'uploads_used': new_count,
        'uploads_remaining': remaining
    }), 200


@web_bp.route('/web/files')
def files_browser():
    """Render the file browser page."""
    return render_template('files.html')


@web_bp.route('/web/list-files')
def list_files():
    """List all uploaded files with metadata."""
    UPLOAD_FOLDER.mkdir(exist_ok=True)

    files = []
    for file_path in UPLOAD_FOLDER.iterdir():
        if file_path.is_file():
            stat = file_path.stat()
            files.append({
                'name': file_path.name,
                'size': stat.st_size,
                'modified': datetime.fromtimestamp(stat.st_mtime).strftime('%Y-%m-%d %H:%M:%S')
            })

    files.sort(key=lambda x: x['modified'], reverse=True)
    return jsonify(files)


@web_bp.route('/web/upload-quota')
def upload_quota():
    """Get upload quota information for the current IP."""
    client_ip = get_client_ip()
    current_count = get_upload_count(client_ip)
    remaining = MAX_FILES_PER_IP - current_count

    return jsonify({
        'uploads_used': current_count,
        'uploads_limit': MAX_FILES_PER_IP,
        'uploads_remaining': remaining,
        'percentage': round((current_count / MAX_FILES_PER_IP) * 100, 1)
    })


@web_bp.route('/web/download/<filename>')
def download_file(filename):
    """Download a file from the uploads folder."""
    # Ensure the uploads folder exists
    UPLOAD_FOLDER.mkdir(exist_ok=True)

    # Get file size for tracking
    file_path = UPLOAD_FOLDER / filename
    file_size = file_path.stat().st_size if file_path.exists() else 0

    # Track the download with size
    client_ip = get_client_ip()
    track_file_download(client_ip, filename, file_size)

    # send_from_directory needs a string path
    return send_from_directory(str(UPLOAD_FOLDER), filename, as_attachment=True)


@web_bp.route('/<filename>.txt')
def serve_txt_file(filename):
    """Serve a .txt file from the uploads folder."""
    return send_from_directory(str(UPLOAD_FOLDER), f"{filename}.txt")


def _zip_bruno_collection(folder_name, download_name, flat=False):
    import zipfile
    import io
    from flask import send_file, current_app
    bruno_path = Path(current_app.root_path) / 'collections' / folder_name
    zip_buffer = io.BytesIO()
    with zipfile.ZipFile(zip_buffer, 'w', zipfile.ZIP_DEFLATED) as zf:
        for file_path in sorted(bruno_path.rglob('*')):
            if file_path.is_file():
                rel = file_path.relative_to(bruno_path)
                arcname = rel if flat else Path(download_name) / rel
                zf.write(file_path, arcname)
    zip_buffer.seek(0)
    return send_file(zip_buffer, mimetype='application/zip', as_attachment=True, download_name=f'{download_name}.zip')


@web_bp.route('/web/download/collection_bruno_v2.zip')
def download_collection_bruno_v2():
    """Download Bruno v2 collection (.bru files) as a zip file."""
    return _zip_bruno_collection('bruno-v2', 'collection_bruno_v2')


@web_bp.route('/web/download/collection_bruno_v3.zip')
def download_collection_bruno_v3():
    """Download Bruno v3 collection (.yml files) as a zip file."""
    return _zip_bruno_collection('bruno-v3', 'collection_bruno_v3')


@web_bp.route('/web/download/collection_bruno_v3_flat.zip')
def download_collection_bruno_v3_flat():
    """Download Bruno v3 collection (.yml files) as a zip file without root folder."""
    return _zip_bruno_collection('bruno-v3', 'collection_bruno_v3_flat', flat=True)


@web_bp.route('/web/download/collection_postman.json')
def download_collection_postman():
    """Download the Postman collection JSON."""
    from flask import current_app
    collections_dir = Path(current_app.root_path) / 'collections' / 'postman'
    return send_from_directory(str(collections_dir), 'collection.json',
                               as_attachment=True,
                               download_name='collection_postman.json')


@web_bp.route('/web/delete/<filename>', methods=['DELETE'])
def delete_file(filename):
    """Delete a file from the uploads folder."""
    try:
        file_path = UPLOAD_FOLDER / filename

        if not file_path.exists():
            return jsonify({'error': 'File not found'}), 404

        # Get file size before deleting
        file_size = file_path.stat().st_size

        # Delete the file
        file_path.unlink()

        # Track the deletion with size
        client_ip = get_client_ip()
        track_file_deletion(client_ip, filename, file_size)

        return jsonify({
            'success': True,
            'message': f'File "{filename}" deleted successfully'
        }), 200
    except Exception as e:
        return jsonify({'error': f'Failed to delete file: {str(e)}'}), 500


# ============================================================
# OAuth2 Authorization Code Flow (Intentionally Vulnerable)
# ============================================================

@web_bp.route('/web/oauth2/login')
def oauth2_login():
    """OAuth2 login page - start the authorization flow."""
    return render_template('oauth2_login.html')


@web_bp.route('/web/oauth2/authorize', methods=['GET', 'POST'])
def oauth2_authorize():
    """
    OAuth2 Authorization Endpoint - shows consent screen.
    VULNERABLE:
    - No redirect_uri validation (Open Redirect)
    - No state parameter validation (CSRF)
    - Predictable authorization codes
    """
    client_id = request.args.get('client_id', '')
    redirect_uri = request.args.get('redirect_uri', '')
    response_type = request.args.get('response_type', '')
    scope = request.args.get('scope', 'read')
    state = request.args.get('state', '')

    if request.method == 'POST':
        username = request.form.get('username', '')
        password = request.form.get('password', '')
        action = request.form.get('action', '')
        redirect_uri = request.form.get('redirect_uri', '')
        client_id = request.form.get('client_id', '')
        state = request.form.get('state', '')
        scope = request.form.get('scope', 'read')

        if action == 'deny':
            # VULNERABLE: Open redirect - redirect_uri is not validated
            if redirect_uri:
                return redirect(f"{redirect_uri}?error=access_denied&state={state}")
            return render_template('oauth2_login.html', error_message="Authorization denied.")

        if username == USERNAME and password == PASSWORD:
            import hashlib
            import time
            # VULNERABLE: Predictable auth code (based on timestamp + username)
            code_input = f"{username}{int(time.time())}"
            auth_code = hashlib.md5(code_input.encode()).hexdigest()[:16]

            # Store the auth code
            OAUTH2_AUTH_CODES[auth_code] = {
                'client_id': client_id,
                'redirect_uri': redirect_uri,
                'username': username,
                'scope': scope,
                'expires': time.time() + 600,  # 10 minutes
            }

            # VULNERABLE: Open redirect - redirect_uri is not validated
            if redirect_uri:
                # VULNERABLE: Auth code in URL (can leak via Referer header)
                sep = '&' if '?' in redirect_uri else '?'
                return redirect(f"{redirect_uri}{sep}code={auth_code}&state={state}")

            return render_template('oauth2_callback.html', code=auth_code, state=state)
        else:
            return render_template('oauth2_authorize.html',
                                   client_id=client_id, redirect_uri=redirect_uri,
                                   scope=scope, state=state,
                                   error_message="Invalid credentials.")

    if response_type != 'code':
        return jsonify({'error': 'unsupported_response_type',
                        'error_description': 'Only response_type=code is supported'}), 400

    return render_template('oauth2_authorize.html',
                           client_id=client_id, redirect_uri=redirect_uri,
                           scope=scope, state=state)


@web_bp.route('/web/oauth2/callback')
def oauth2_callback():
    """OAuth2 Callback - receives the authorization code and exchanges it for a token."""
    code = request.args.get('code', '')
    state = request.args.get('state', '')
    error = request.args.get('error', '')

    if error:
        return render_template('oauth2_callback.html', error=error)

    return render_template('oauth2_callback.html', code=code, state=state)


@web_bp.route('/web/oauth2/profile')
def oauth2_profile():
    """OAuth2 protected profile page - requires valid Bearer token."""
    import time
    auth_header = request.headers.get('Authorization', '')
    token = request.args.get('token', '')  # VULNERABLE: Token in query string

    bearer_token = ''
    if auth_header.startswith('Bearer '):
        bearer_token = auth_header[7:]
    elif token:
        bearer_token = token

    if not bearer_token or bearer_token not in OAUTH2_TOKENS:
        return jsonify({
            'error': 'invalid_token',
            'error_description': 'Access token is missing, expired, or invalid.',
            'hint': 'Get a token via /web/oauth2/login or POST /api/v1/oauth2/token'
        }), 401

    token_data = OAUTH2_TOKENS[bearer_token]
    if time.time() > token_data['expires']:
        del OAUTH2_TOKENS[bearer_token]
        return jsonify({'error': 'token_expired'}), 401

    return jsonify({
        'username': token_data['username'],
        'email': f"{token_data['username']}@vulapp.local",
        'scope': token_data['scope'],
        'client_id': token_data['client_id'],
    })


