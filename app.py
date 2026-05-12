from flask import Flask, request, render_template, redirect, url_for, make_response, jsonify
from datetime import datetime
import sqlite3
import os
import csv
from io import StringIO

app = Flask(__name__)
DB_PATH = '/home/ayman/phishing-platform/database.db'

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    # Table 1 : Tracking des victimes
    conn.execute('''CREATE TABLE IF NOT EXISTS tracking 
                    (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                     user_id TEXT, 
                     password TEXT,
                     timestamp TEXT, 
                     ip TEXT, 
                     user_agent TEXT)''')
    
    # Table 2 : Résultats du Quiz (Sensibilisation)
    conn.execute('''CREATE TABLE IF NOT EXISTS quiz_results 
                    (id INTEGER PRIMARY KEY AUTOINCREMENT, 
                     email TEXT, 
                     score INTEGER, 
                     date TIMESTAMP DEFAULT CURRENT_TIMESTAMP)''')
    conn.commit()
    conn.close()

@app.route('/')
def home():
    return redirect(url_for('login'))

# --- ROUTE LOGIN (Capture Design + Identifiants) ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    # Récupération des paramètres de design pour ne pas perdre le style
    titre = request.args.get('titre', 'Portail Collaborateur')
    msg = request.args.get('msg', 'Identifiez-vous pour accéder au service.')
    couleur = request.args.get('couleur', '#2563eb')
    bouton = request.args.get('bouton', 'Se connecter')
    img = request.args.get('img', 'office')

    if request.method == 'POST':
        email = request.form.get('email')
        password = request.form.get('password')
        ip = request.remote_addr
        user_agent = request.headers.get('User-Agent')
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M")

        conn = get_db()
        conn.execute('INSERT INTO tracking (user_id, password, timestamp, ip, user_agent) VALUES (?, ?, ?, ?, ?)',
                     (email, password, timestamp, ip, user_agent))
        conn.commit()
        conn.close()

        # Redirection vers l'alerte
        return redirect(url_for('alerte'))

    return render_template('login.html', titre=titre, msg=msg, couleur=couleur, bouton=bouton, img=img)

@app.route('/alerte')
def alerte():
    return render_template('alerte.html')

@app.route('/quiz')
def quiz():
    return render_template('quiz.html')

# --- ROUTE RÉCEPTION QCM (Important pour Dashboard) ---
@app.route('/submit_quiz', methods=['POST'])
def submit_quiz():
    email = request.form.get('email')
    if email:
        conn = get_db()
        conn.execute('INSERT INTO quiz_results (email, score) VALUES (?, ?)', (email, 1))
        conn.commit()
        conn.close()
    return redirect(url_for('sensibilisation'))

@app.route('/sensibilisation')
def sensibilisation():
    return render_template('sensibilisation.html')

@app.route('/generateur')
def generateur():
    return render_template('generateur.html')

# --- DASHBOARD (Avec victimes et scores) ---
@app.route('/dashboard')
def dashboard():
    conn = get_db()
    conn.row_factory = sqlite3.Row
    
    # 1. Récupérer les victimes
    victimes = conn.execute('SELECT * FROM tracking ORDER BY id DESC').fetchall()
    # 2. Récupérer les scores du QCM
    scores = conn.execute('SELECT * FROM quiz_results ORDER BY id DESC').fetchall()
    
    total = len(victimes)
    conn.close()
    
    return render_template('dashboard.html', data=victimes, scores=scores, total=total)

# --- EXPORT CSV ---
@app.route('/export')
def export_csv():
    conn = get_db()
    cursor = conn.execute('SELECT id, user_id, timestamp, ip FROM tracking')
    rows = cursor.fetchall()
    conn.close()

    si = StringIO()
    cw = csv.writer(si)
    cw.writerow(['ID', 'Email', 'Date', 'IP'])
    cw.writerows(rows)
    
    output = make_response(si.getvalue())
    output.headers["Content-Disposition"] = "attachment; filename=rapport_pfa.csv"
    output.headers["Content-type"] = "text/csv"
    return output

if __name__ == '__main__':
    init_db() 
    app.run(host='0.0.0.0', port=5000, debug=True)
