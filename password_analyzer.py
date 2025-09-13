#!/usr/bin/env python3

import hashlib
import re
import requests
import sqlite3
import json
import time
from datetime import datetime
from flask import Flask, render_template, request, jsonify
from flask_socketio import SocketIO, emit
import threading
import string
import random
import math
import logging

# Configure logging
logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

class PasswordAnalyzer:
    """Core password analysis and security checking class"""
    
    def __init__(self):
        self.common_passwords = self.load_common_passwords()
        self.breach_cache = {}
        self.analysis_history = []
        self.init_database()
        
    def init_database(self):
        """Initialize SQLite database for storing analysis results"""
        self.conn = sqlite3.connect('password_analysis.db', check_same_thread=False)
        self.conn.execute('''
            CREATE TABLE IF NOT EXISTS password_analysis (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                password_hash TEXT,
                strength_score INTEGER,
                security_level TEXT,
                vulnerabilities TEXT,
                breach_status TEXT,
                entropy REAL,
                crack_time TEXT
            )
        ''')
        
        self.conn.execute('''
            CREATE TABLE IF NOT EXISTS breach_checks (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT,
                password_hash TEXT,
                breach_count INTEGER,
                source TEXT
            )
        ''')
        self.conn.commit()

    def load_common_passwords(self):
        """Loading some common passwords list"""
        common_passwords = [
            "123456", "password", "12345678", "qwerty", "123456789", "12345",
            "1234", "111111", "1234567", "dragon", "123123", "baseball",
            "abc123", "football", "monkey", "letmein", "shadow", "master",
            "666666", "qwertyuiop", "123321", "mustang", "1234567890",
            "michael", "654321", "superman", "1qaz2wsx", "7777777", "121212",
            "000000", "qazwsx", "123qwe", "killer", "trustno1", "jordan",
            "jennifer", "zxcvbnm", "asdfgh", "hunter", "buster", "soccer",
            "harley", "batman", "andrew", "tigger", "sunshine", "iloveyou",
            "2000", "charlie", "robert", "thomas", "hockey", "ranger",
            "daniel", "starwars", "klaster", "112233", "george", "computer",
            "michelle", "jessica", "pepper", "1111", "zxcvbn", "555555",
            "11111111", "131313", "freedom", "777777", "pass", "maggie",
            "159753", "aaaaaa", "ginger", "princess", "joshua", "cheese",
            "amanda", "summer", "love", "ashley", "nicole", "chelsea",
            "biteme", "matthew", "access", "yankees", "987654321", "dallas",
            "austin", "thunder", "taylor", "matrix", "mobilemail", "mom",
            "monitor", "monitoring", "montana", "moon", "moscow"
        ]
        return set(common_passwords)

    def calculate_entropy(self, password):
        """Calculate password entropy"""
        charset_size = 0
        
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'[0-9]', password):
            charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', password):
            charset_size += 32
            
        if charset_size == 0:
            return 0
            
        entropy = len(password) * math.log2(charset_size)
        return round(entropy, 2)

    def estimate_crack_time(self, password):
        """Estimate time to crack password using brute force"""
        charset_size = 0
        
        if re.search(r'[a-z]', password):
            charset_size += 26
        if re.search(r'[A-Z]', password):
            charset_size += 26
        if re.search(r'[0-9]', password):
            charset_size += 10
        if re.search(r'[^a-zA-Z0-9]', password):
            charset_size += 32
            
        if charset_size == 0:
            return "Instantly"
            
        # Assume 1 billion guesses per second
        guesses_per_second = 1000000000
        total_combinations = charset_size ** len(password)
        average_guesses = total_combinations / 2
        seconds = average_guesses / guesses_per_second
        
        if seconds < 1:
            return "Less than 1 second"
        elif seconds < 60:
            return f"{int(seconds)} seconds"
        elif seconds < 3600:
            return f"{int(seconds/60)} minutes"
        elif seconds < 86400:
            return f"{int(seconds/3600)} hours"
        elif seconds < 31536000:
            return f"{int(seconds/86400)} days"
        elif seconds < 31536000000:
            return f"{int(seconds/31536000)} years"
        else:
            return "Centuries"

    def check_password_strength(self, password):
        """Comprehensive password strength analysis"""
        vulnerabilities = []
        score = 0
        
        # Length check
        if len(password) < 8:
            vulnerabilities.append("Password too short (minimum 8 characters)")
        elif len(password) >= 8:
            score += 20
        if len(password) >= 12:
            score += 10
        if len(password) >= 16:
            score += 10
            
        # Character variety
        if re.search(r'[a-z]', password):
            score += 10
        else:
            vulnerabilities.append("No lowercase letters")
            
        if re.search(r'[A-Z]', password):
            score += 10
        else:
            vulnerabilities.append("No uppercase letters")
            
        if re.search(r'[0-9]', password):
            score += 10
        else:
            vulnerabilities.append("No numbers")
            
        if re.search(r'[^a-zA-Z0-9]', password):
            score += 15
        else:
            vulnerabilities.append("No special characters")
            
        # Pattern checks
        if re.search(r'(.)\1{2,}', password):
            vulnerabilities.append("Contains repeated characters")
            score -= 10
            
        if re.search(r'(012|123|234|345|456|567|678|789|890)', password):
            vulnerabilities.append("Contains sequential numbers")
            score -= 10
            
        if re.search(r'(abc|bcd|cde|def|efg|fgh|ghi|hij|ijk|jkl|klm|lmn|mno|nop|opq|pqr|qrs|rst|stu|tuv|uvw|vwx|wxy|xyz)', password.lower()):
            vulnerabilities.append("Contains sequential letters")
            score -= 10
            
        # Common password check
        if password.lower() in self.common_passwords:
            vulnerabilities.append("Password is in common passwords list")
            score -= 30
            
        # Dictionary word check
        if self.contains_dictionary_word(password):
            vulnerabilities.append("Contains common dictionary words")
            score -= 15
            
        # Personal info patterns
        if re.search(r'(password|123456|qwerty|admin|user|login)', password.lower()):
            vulnerabilities.append("Contains predictable patterns")
            score -= 20
            
        # Ensure score is between 0 and 100
        score = max(0, min(100, score))
        
        # Determine security level
        if score >= 80:
            security_level = "Very Strong"
        elif score >= 60:
            security_level = "Strong"
        elif score >= 40:
            security_level = "Medium"
        elif score >= 20:
            security_level = "Weak"
        else:
            security_level = "Very Weak"
            
        return {
            'score': score,
            'security_level': security_level,
            'vulnerabilities': vulnerabilities,
            'entropy': self.calculate_entropy(password),
            'crack_time': self.estimate_crack_time(password)
        }

    def contains_dictionary_word(self, password):
        """Check if password contains common dictionary words"""
        common_words = [
            "love", "hate", "good", "bad", "home", "work", "life", "time",
            "year", "day", "night", "light", "dark", "white", "black",
            "red", "blue", "green", "yellow", "orange", "purple", "pink",
            "cat", "dog", "bird", "fish", "tree", "flower", "house", "car"
        ]
        
        password_lower = password.lower()
        for word in common_words:
            if word in password_lower:
                return True
        return False

    def check_haveibeenpwned(self, password):
        """Check password against Have I Been Pwned database"""
        try:
            # Create SHA-1 hash of password
            sha1_hash = hashlib.sha1(password.encode('utf-8')).hexdigest().upper()
            prefix = sha1_hash[:5]
            suffix = sha1_hash[5:]
            
            # Check cache first
            if sha1_hash in self.breach_cache:
                return self.breach_cache[sha1_hash]
            
            # Query Have I Been Owned API
            url = f"https://api.pwnedpasswords.com/range/{prefix}"
            response = requests.get(url, timeout=5)
            
            if response.status_code == 200:
                hashes = response.text.splitlines()
                for hash_line in hashes:
                    hash_suffix, count = hash_line.split(':')
                    if hash_suffix == suffix:
                        breach_count = int(count)
                        self.breach_cache[sha1_hash] = breach_count
                        
                        # Store in database
                        self.conn.execute('''
                            INSERT INTO breach_checks (timestamp, password_hash, breach_count, source)
                            VALUES (?, ?, ?, ?)
                        ''', (datetime.now().isoformat(), sha1_hash, breach_count, "HaveIBeenPwned"))
                        self.conn.commit()
                        
                        return breach_count
                
                # Password not found in breaches
                self.breach_cache[sha1_hash] = 0
                return 0
            else:
                logger.warning(f"Failed to check breach database: {response.status_code}")
                return -1
                
        except Exception as e:
            logger.error(f"Error checking breach database: {e}")
            return -1

    def generate_secure_password(self, length=16, include_symbols=True):
        """Generate a secure password"""
        lowercase = string.ascii_lowercase
        uppercase = string.ascii_uppercase
        digits = string.digits
        symbols = "!@#$%^&*()_+-=[]{}|;:,.<>?" if include_symbols else ""
        
        # Ensure at least one character from each category
        password = [
            random.choice(lowercase),
            random.choice(uppercase),
            random.choice(digits)
        ]
        
        if include_symbols:
            password.append(random.choice(symbols))
        
        # Fill the rest of the password
        all_chars = lowercase + uppercase + digits + symbols
        for _ in range(length - len(password)):
            password.append(random.choice(all_chars))
        
        # Shuffle the password
        random.shuffle(password)
        return ''.join(password)

    def analyze_password(self, password):
        """Complete password analysis"""
        analysis_start = time.time()
        
        # Basic strength analysis
        strength_analysis = self.check_password_strength(password)
        
        # Breach check
        breach_count = self.check_haveibeenpwned(password)
        if breach_count > 0:
            breach_status = f"Found in {breach_count:,} breaches"
            strength_analysis['vulnerabilities'].append(f"Password compromised in {breach_count:,} data breaches")
            # Reduce score for breached passwords
            strength_analysis['score'] = max(0, strength_analysis['score'] - 40)
        elif breach_count == 0:
            breach_status = "Not found in known breaches"
        else:
            breach_status = "Could not check breach database"
        
        # Create password hash for storage (don't store actual password)
        password_hash = hashlib.sha256(password.encode('utf-8')).hexdigest()
        
        analysis_result = {
            'timestamp': datetime.now().isoformat(),
            'password_hash': password_hash,
            'strength_score': strength_analysis['score'],
            'security_level': strength_analysis['security_level'],
            'vulnerabilities': strength_analysis['vulnerabilities'],
            'breach_status': breach_status,
            'breach_count': breach_count if breach_count >= 0 else 0,
            'entropy': strength_analysis['entropy'],
            'crack_time': strength_analysis['crack_time'],
            'analysis_time': round(time.time() - analysis_start, 2)
        }
        
        # Store in database
        self.conn.execute('''
            INSERT INTO password_analysis (timestamp, password_hash, strength_score, 
                                         security_level, vulnerabilities, breach_status, 
                                         entropy, crack_time)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        ''', (
            analysis_result['timestamp'],
            password_hash,
            analysis_result['strength_score'],
            analysis_result['security_level'],
            json.dumps(analysis_result['vulnerabilities']),
            breach_status,
            analysis_result['entropy'],
            analysis_result['crack_time']
        ))
        self.conn.commit()
        
        # Add to history
        self.analysis_history.append(analysis_result)
        if len(self.analysis_history) > 100:  # Keep last 100 analyses
            self.analysis_history.pop(0)
        
        return analysis_result

    def get_statistics(self):
        """Get analysis statistics"""
        try:
            cursor = self.conn.execute('''
                SELECT 
                    COUNT(*) as total_analyses,
                    AVG(strength_score) as avg_score,
                    COUNT(CASE WHEN security_level = 'Very Weak' THEN 1 END) as very_weak,
                    COUNT(CASE WHEN security_level = 'Weak' THEN 1 END) as weak,
                    COUNT(CASE WHEN security_level = 'Medium' THEN 1 END) as medium,
                    COUNT(CASE WHEN security_level = 'Strong' THEN 1 END) as strong,
                    COUNT(CASE WHEN security_level = 'Very Strong' THEN 1 END) as very_strong,
                    COUNT(CASE WHEN breach_status LIKE 'Found in%' THEN 1 END) as breached_passwords
                FROM password_analysis
            ''')
            
            stats = cursor.fetchone()
            
            return {
                'total_analyses': stats[0] or 0,
                'average_score': round(stats[1] or 0, 1),
                'distribution': {
                    'very_weak': stats[2] or 0,
                    'weak': stats[3] or 0,
                    'medium': stats[4] or 0,
                    'strong': stats[5] or 0,
                    'very_strong': stats[6] or 0
                },
                'breached_passwords': stats[7] or 0,
                'recent_analyses': len(self.analysis_history)
            }
        except Exception as e:
            logger.error(f"Error getting statistics: {e}")
            return {
                'total_analyses': 0,
                'average_score': 0,
                'distribution': {'very_weak': 0, 'weak': 0, 'medium': 0, 'strong': 0, 'very_strong': 0},
                'breached_passwords': 0,
                'recent_analyses': 0
            }

# Flask Web Application
app = Flask(__name__)
app.config['SECRET_KEY'] = 'password_analyzer_2024'
socketio = SocketIO(app, cors_allowed_origins="*")

# Global analyzer instance
analyzer = PasswordAnalyzer()

@app.route('/')
def dashboard():
    """Main dashboard page"""
    return render_template('dashboard.html')

@app.route('/api/analyze', methods=['POST'])
def api_analyze():
    """API endpoint for password analysis"""
    try:
        data = request.get_json()
        password = data.get('password', '')
        
        if not password:
            return jsonify({'error': 'Password is required'}), 400
        
        if len(password) > 128:  # Reasonable limit
            return jsonify({'error': 'Password too long'}), 400
        
        result = analyzer.analyze_password(password)
        
        # Emit real-time update
        socketio.emit('new_analysis', {
            'score': result['strength_score'],
            'level': result['security_level'],
            'breach_status': result['breach_status']
        })
        
        return jsonify(result)
        
    except Exception as e:
        logger.error(f"Error in password analysis: {e}")
        return jsonify({'error': 'Analysis failed'}), 500

@app.route('/api/generate', methods=['POST'])
def api_generate():
    """API endpoint for password generation"""
    try:
        data = request.get_json() or {}
        length = min(64, max(8, data.get('length', 16)))  # Between 8 and 64
        include_symbols = data.get('include_symbols', True)
        
        password = analyzer.generate_secure_password(length, include_symbols)
        analysis = analyzer.check_password_strength(password)
        
        return jsonify({
            'password': password,
            'strength_score': analysis['score'],
            'security_level': analysis['security_level'],
            'entropy': analysis['entropy'],
            'crack_time': analysis['crack_time']
        })
        
    except Exception as e:
        logger.error(f"Error generating password: {e}")
        return jsonify({'error': 'Generation failed'}), 500

@app.route('/api/stats')
def api_stats():
    """API endpoint for statistics"""
    return jsonify(analyzer.get_statistics())

@app.route('/api/history')
def api_history():
    """API endpoint for analysis history"""
    return jsonify(analyzer.analysis_history[-20:])  # Last 20 analyses

@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    emit('status', {'status': 'Connected to Password Analyzer'})

if __name__ == '__main__':
    logger.info("Starting Password Security Analyzer on http://localhost:5000")
    socketio.run(app, host='0.0.0.0', port=8080, debug=False)