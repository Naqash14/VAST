import os, subprocess, json
from datetime import datetime
from flask import Flask, render_template, request, jsonify, redirect, url_for
from flask_sqlalchemy import SQLAlchemy
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user

app = Flask(__name__)
app.config['SECRET_KEY'] = 'vast-secure-2026'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///vast_v3.db'
app.config['UPLOAD_FOLDER'] = 'uploads'

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = 'home'

os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

class User(UserMixin, db.Model):
    id = db.Column(db.Integer, primary_key=True) # FIXED: Removed the extra 0
    name = db.Column(db.String(100))
    username = db.Column(db.String(100), unique=True, nullable=False)
    password = db.Column(db.String(100), nullable=False)
    projects = db.relationship('Project', backref='owner', lazy=True)

class Project(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), nullable=False)
    code = db.Column(db.Text, nullable=False)
    results = db.Column(db.Text) 
    date_created = db.Column(db.DateTime, default=datetime.utcnow)
    user_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)

@login_manager.user_loader
def load_user(user_id):
    return db.session.get(User, int(user_id))

@app.route('/')
def home():
    if current_user.is_authenticated: return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/api/signup', methods=['POST'])
def signup():
    data = request.get_json()
    email = data.get('email')
    password = data.get('password')
    
    if User.query.filter_by(username=email).first():
        return jsonify({"success": False, "message": "User already exists"}), 400
    
    new_user = User(name=data.get('name'), username=email, password=password)
    db.session.add(new_user)
    db.session.commit()
    
    # Auto-login is still disabled as requested
    return jsonify({"success": True, "message": "Signup successful! Please Sign In."})

@app.route('/api/signin', methods=['POST'])
def signin():
    data = request.get_json()
    user = User.query.filter_by(username=data.get('email')).first()
    if user and user.password == data.get('password'):
        login_user(user)
        return jsonify({"success": True})
    return jsonify({"success": False, "message": "Invalid email or password"}), 401

@app.route('/dashboard')
@login_required
def dashboard():
    return render_template('dashboard.html', user=current_user)

@app.route('/scan', methods=['GET', 'POST'])
@login_required
def scan():
    findings, code, project_name = [], "", ""
    if request.method == 'POST':
        project_name = request.form.get('project_name')
        file = request.files.get('code_file')
        code = file.read().decode('utf-8') if (file and file.filename != '') else request.form.get('code', '')

        if code.strip():
            file_path = os.path.join(app.config['UPLOAD_FOLDER'], "target.c")
            with open(file_path, 'w') as f: f.write(code)
            semgrep_path = '/home/naqash/VAST_Project/venv/bin/semgrep'
            try:
                result = subprocess.run([semgrep_path, 'scan', '--config=p/c', '--config=p/security-audit', '--json', '--quiet', file_path], capture_output=True, text=True)
                raw_json = result.stdout if result.stdout.strip() else '{"results": []}'
                findings = json.loads(raw_json).get('results', [])
                db.session.add(Project(name=project_name, code=code, results=raw_json, user_id=current_user.id))
                db.session.commit()
            except Exception as e: print(f"Error: {e}")
    return render_template('scan.html', findings=findings, code=code, project_name=project_name, user=current_user)

@app.route('/history')
@login_required
def history():
    projects = Project.query.filter_by(user_id=current_user.id).order_by(Project.date_created.desc()).all()
    return render_template('history.html', projects=projects, user=current_user)

@app.route('/view_project/<int:project_id>')
@login_required
def view_project(project_id):
    project = Project.query.get_or_404(project_id)
    if project.user_id != current_user.id: return redirect(url_for('dashboard'))
    findings = json.loads(project.results).get('results', [])
    return render_template('scan.html', findings=findings, code=project.code, project_name=project.name, user=current_user)

@app.route('/delete_project/<int:project_id>', methods=['POST'])
@login_required
def delete_project(project_id):
    project = Project.query.get_or_404(project_id)
    if project.user_id == current_user.id:
        db.session.delete(project)
        db.session.commit()
    return redirect(url_for('history'))

@app.route('/logout')
def logout():
    logout_user()
    return redirect(url_for('home'))

if __name__ == '__main__':
    with app.app_context(): db.create_all()
    app.run(debug=True, port=3000)
