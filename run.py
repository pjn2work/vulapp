#!/usr/bin/env python
"""Entry point to run the vulnerable Flask application."""
import os
from vulapp.app import app

if __name__ == '__main__':
    # Debug mode (Werkzeug debugger + auto-reload) only when VULAPP_DEBUG=1 is set.
    debug = os.environ.get('VULAPP_DEBUG') == '1'
    app.run(debug=debug, port=5000, host='0.0.0.0')
