import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
from io import BytesIO
import numpy as np
from datetime import datetime, timedelta
import base64
import json
import time
import hashlib
import sqlite3
import re
import secrets
from sklearn.linear_model import LinearRegression
from sklearn.preprocessing import PolynomialFeatures
import warnings
warnings.filterwarnings('ignore')

# ==================== PAGE CONFIGURATION ====================
# This sets up the web page title, icon, and layout
st.set_page_config(
    page_title="Automated sales data Analysis system",
    page_icon="📊",
    layout="wide",
    initial_sidebar_state="expanded"
)

# ==================== DATABASE SETUP ====================
# Creates SQLite database and tables for user management
def init_db():
    """Initialize database with users, login_history, and reset_tokens tables"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    # Check if users table exists
    c.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='users'")
    table_exists = c.fetchone()
    
    if not table_exists:
        # Create users table with all columns
        c.execute('''
            CREATE TABLE users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password TEXT NOT NULL,
                email TEXT UNIQUE NOT NULL,
                full_name TEXT,
                failed_attempts INTEGER DEFAULT 0,
                locked_until TIMESTAMP,
                last_login TIMESTAMP,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
        ''')
    else:
        # Add missing columns if table already exists
        c.execute("PRAGMA table_info(users)")
        columns = [column[1] for column in c.fetchall()]
        
        if 'full_name' not in columns:
            try:
                c.execute("ALTER TABLE users ADD COLUMN full_name TEXT")
            except:
                pass
        
        if 'failed_attempts' not in columns:
            try:
                c.execute("ALTER TABLE users ADD COLUMN failed_attempts INTEGER DEFAULT 0")
            except:
                pass
        
        if 'locked_until' not in columns:
            try:
                c.execute("ALTER TABLE users ADD COLUMN locked_until TIMESTAMP")
            except:
                pass
        
        if 'last_login' not in columns:
            try:
                c.execute("ALTER TABLE users ADD COLUMN last_login TIMESTAMP")
            except:
                pass
    
    # Create login_history table to track all login attempts
    c.execute('''
        CREATE TABLE IF NOT EXISTS login_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            login_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address TEXT,
            success BOOLEAN,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    # Create reset_tokens table for password reset functionality
    c.execute('''
        CREATE TABLE IF NOT EXISTS reset_tokens (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER,
            token TEXT UNIQUE,
            expires_at TIMESTAMP,
            used BOOLEAN DEFAULT 0,
            FOREIGN KEY (user_id) REFERENCES users (id)
        )
    ''')
    
    conn.commit()
    conn.close()

# Initialize database when app starts
init_db()

# ==================== AUTHENTICATION FUNCTIONS ====================
# ==================== VIVA: Tell about SHA-256 hashing ====================
def hash_password(password):
    """Convert plain password to SHA-256 hash with salt for security"""
    salt = "sales_analyzer_salt"
    return hashlib.sha256((password + salt).encode()).hexdigest()

# ==================== VIVA: Email validation using regex ====================
def validate_email(email):
    """Check if email format is valid using regex pattern"""
    pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
    return re.match(pattern, email) is not None

# ==================== VIVA: Password strength validation ====================
def validate_password_strength(password):
    """Check if password meets security requirements: 8 chars, uppercase, lowercase, number, special char"""
    if len(password) < 8:
        return False, "Password must be at least 8 characters long"
    if not re.search(r"[A-Z]", password):
        return False, "Password must contain at least one uppercase letter"
    if not re.search(r"[a-z]", password):
        return False, "Password must contain at least one lowercase letter"
    if not re.search(r"\d", password):
        return False, "Password must contain at least one number"
    if not re.search(r"[!@#$%^&*(),.?\":{}|<>]", password):
        return False, "Password must contain at least one special character"
    return True, "Password is strong"

# ==================== VIVA: User registration function ====================
def add_user(username, password, email, full_name=""):
    """Add new user to database after validation"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    try:
        # Check if username already exists
        c.execute("SELECT id FROM users WHERE username=?", (username,))
        if c.fetchone():
            return False, "Username already exists"
        
        # Check if email already exists
        c.execute("SELECT id FROM users WHERE email=?", (email,))
        if c.fetchone():
            return False, "Email already registered"
        
        # Validate email format
        if not validate_email(email):
            return False, "Invalid email format"
        
        # Validate password strength
        is_strong, msg = validate_password_strength(password)
        if not is_strong:
            return False, msg
        
        # Insert user into database
        c.execute("""
            INSERT INTO users (username, password, email, full_name) 
            VALUES (?, ?, ?, ?)
        """, (username, hash_password(password), email, full_name))
        conn.commit()
        return True, "Registration successful!"
    except Exception as e:
        return False, f"Registration failed: {str(e)}"
    finally:
        conn.close()

# ==================== VIVA: User login with account lockout ====================
def verify_user(username, password, ip_address="unknown"):
    """Verify user credentials with account lockout after 5 failed attempts"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    try:
        # Get user from database
        c.execute("""
            SELECT id, password, failed_attempts, locked_until 
            FROM users WHERE username=?
        """, (username,))
        user = c.fetchone()
        
        if not user:
            return False, "Invalid username or password"
        
        user_id, stored_password, failed_attempts, locked_until = user
        
        # Check if account is locked
        if locked_until:
            try:
                lock_time = datetime.strptime(locked_until, '%Y-%m-%d %H:%M:%S')
                if datetime.now() < lock_time:
                    remaining = (lock_time - datetime.now()).seconds // 60
                    return False, f"Account locked. Try again in {remaining} minutes"
            except:
                pass
        
        # Verify password
        if stored_password == hash_password(password):
            # Reset failed attempts on successful login
            c.execute("""
                UPDATE users 
                SET failed_attempts=0, last_login=?, locked_until=NULL 
                WHERE id=?
            """, (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), user_id))
            
            # Log successful login
            c.execute("""
                INSERT INTO login_history (user_id, ip_address, success) 
                VALUES (?, ?, 1)
            """, (user_id, ip_address))
            
            conn.commit()
            return True, "Login successful!"
        else:
            # Increment failed attempts on wrong password
            failed_attempts = (failed_attempts or 0) + 1
            locked_until = None
            
            # Lock account after 5 failed attempts
            if failed_attempts >= 5:
                locked_until = (datetime.now() + timedelta(minutes=15)).strftime('%Y-%m-%d %H:%M:%S')
                message = "Account locked for 15 minutes due to too many failed attempts"
            else:
                message = f"Invalid password. {5 - failed_attempts} attempts remaining"
            
            c.execute("""
                UPDATE users 
                SET failed_attempts=?, locked_until=? 
                WHERE id=?
            """, (failed_attempts, locked_until, user_id))
            
            # Log failed login
            c.execute("""
                INSERT INTO login_history (user_id, ip_address, success) 
                VALUES (?, ?, 0)
            """, (user_id, ip_address))
            
            conn.commit()
            return False, message
            
    except Exception as e:
        return False, f"Login error: {str(e)}"
    finally:
        conn.close()

# Generate password reset token
def generate_reset_token(email):
    """Generate a unique token for password reset"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    try:
        c.execute("SELECT id FROM users WHERE email=?", (email,))
        user = c.fetchone()
        
        if not user:
            return False, "Email not found"
        
        user_id = user[0]
        token = secrets.token_urlsafe(32)
        expires_at = (datetime.now() + timedelta(hours=1)).strftime('%Y-%m-%d %H:%M:%S')
        
        c.execute("""
            INSERT INTO reset_tokens (user_id, token, expires_at) 
            VALUES (?, ?, ?)
        """, (user_id, token, expires_at))
        
        conn.commit()
        return True, token
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()

def reset_password(token, new_password):
    """Reset user password using valid token"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    try:
        c.execute("""
            SELECT user_id FROM reset_tokens 
            WHERE token=? AND expires_at>? AND used=0
        """, (token, datetime.now().strftime('%Y-%m-%d %H:%M:%S')))
        result = c.fetchone()
        
        if not result:
            return False, "Invalid or expired token"
        
        user_id = result[0]
        
        is_strong, msg = validate_password_strength(new_password)
        if not is_strong:
            return False, msg
        
        c.execute("""
            UPDATE users SET password=? WHERE id=?
        """, (hash_password(new_password), user_id))
        
        c.execute("UPDATE reset_tokens SET used=1 WHERE token=?", (token,))
        
        conn.commit()
        return True, "Password reset successful!"
    except Exception as e:
        return False, str(e)
    finally:
        conn.close()

def get_user_stats(username):
    """Get user statistics like login count and last login"""
    conn = sqlite3.connect('users.db')
    c = conn.cursor()
    
    try:
        c.execute("""
            SELECT u.created_at, u.last_login, u.failed_attempts,
                   COUNT(lh.id) as total_logins,
                   SUM(CASE WHEN lh.success=1 THEN 1 ELSE 0 END) as successful_logins
            FROM users u
            LEFT JOIN login_history lh ON u.id = lh.user_id
            WHERE u.username=?
            GROUP BY u.id
        """, (username,))
        return c.fetchone()
    except:
        return None
    finally:
        conn.close()

# ==================== SESSION STATE ====================
# Initialize all session variables to store app state
if 'dark_mode' not in st.session_state:
    st.session_state.dark_mode = False
if 'step' not in st.session_state:
    st.session_state.step = 1
if 'df' not in st.session_state:
    st.session_state.df = None
if 'cleaned_df' not in st.session_state:
    st.session_state.cleaned_df = None
if 'uploaded_file_name' not in st.session_state:
    st.session_state.uploaded_file_name = None
if 'logged_in' not in st.session_state:
    st.session_state.logged_in = False
if 'username' not in st.session_state:
    st.session_state.username = None
if 'show_login' not in st.session_state:
    st.session_state.show_login = True
if 'show_register' not in st.session_state:
    st.session_state.show_register = False
if 'show_forgot' not in st.session_state:
    st.session_state.show_forgot = False
if 'login_attempts' not in st.session_state:
    st.session_state.login_attempts = 0

# ==================== CUSTOM CSS FOR STYLING ====================
st.markdown("""
<style>
    @import url('https://fonts.googleapis.com/css2?family=Poppins:wght@300;400;500;600;700&display=swap');
    
    .main {
        padding: 0rem 1rem;
        font-family: 'Poppins', sans-serif;
    }
    
    .app-title {
        font-size: 3rem;
        font-weight: 700;
        text-align: center;
        padding: 1rem;
        margin-bottom: 1rem;
        animation: fadeIn 0.8s ease-in;
        color: #333;
    }
    
    .login-container {
        max-width: 450px;
        margin: 30px auto;
        padding: 40px;
        background: white;
        border-radius: 20px;
        box-shadow: 0 10px 40px rgba(0,0,0,0.1);
        animation: slideUp 0.8s ease-out;
    }
    
    .login-header {
        text-align: center;
        margin-bottom: 30px;
    }
    
    .login-header h2 {
        color: #667eea;
        font-size: 2rem;
        margin-bottom: 10px;
    }
    
    .login-header p {
        color: #666;
    }
    
    .password-strength {
        margin-top: 5px;
        padding: 5px;
        border-radius: 5px;
        font-size: 0.8rem;
    }
    
    .strength-weak {
        background: #ff4444;
        color: white;
    }
    
    .strength-medium {
        background: #ffbb33;
        color: white;
    }
    
    .strength-strong {
        background: #00C851;
        color: white;
    }
    
    .feature-card {
        background: white;
        padding: 1.5rem;
        border-radius: 15px;
        box-shadow: 0 10px 30px rgba(0,0,0,0.05);
        text-align: center;
        transition: all 0.3s;
        border: 1px solid #f0f0f0;
        height: 180px;
        width: 100%;
        display: flex;
        flex-direction: column;
        align-items: center;
        justify-content: center;
        margin: 0.5rem 0;
    }
    
    .feature-card:hover {
        transform: translateY(-5px);
        box-shadow: 0 15px 40px rgba(102, 126, 234, 0.15);
        border-color: #667eea;
    }
    
    .feature-title {
        font-size: 1.3rem;
        font-weight: 600;
        color: #667eea;
        margin-bottom: 0.5rem;
    }
    
    .feature-desc {
        color: #666;
        font-size: 0.9rem;
    }
    
    .stat-card {
        background: white;
        padding: 1.5rem;
        border-radius: 15px;
        box-shadow: 0 10px 30px rgba(0,0,0,0.05);
        text-align: center;
        border: 1px solid #f0f0f0;
    }
    
    .stat-value {
        font-size: 2rem;
        font-weight: 700;
        color: #667eea;
        margin: 0.5rem 0;
    }
    
    .stat-label {
        color: #666;
        font-size: 0.9rem;
        text-transform: uppercase;
    }
    
    .stButton > button {
        background: #667eea;
        color: white;
        border: none;
        padding: 0.8rem 2rem;
        border-radius: 50px;
        font-weight: 600;
        font-size: 1rem;
        transition: all 0.3s;
        width: 100%;
    }
    .stButton > button:hover {
        background: #764ba2;
        transform: translateY(-2px);
        box-shadow: 0 10px 30px rgba(102, 126, 234, 0.4);
    }
    
    .stTabs [data-baseweb="tab-list"] {
        gap: 1rem;
        background: #f8f9fa;
        padding: 0.8rem;
        border-radius: 15px;
        margin-bottom: 1rem;
    }
    .stTabs [data-baseweb="tab"] {
        border-radius: 10px;
        padding: 0.8rem 1.5rem;
        font-weight: 500;
        color: #666;
    }
    .stTabs [aria-selected="true"] {
        background: #667eea !important;
        color: white !important;
    }
    
    .welcome-card {
        background: linear-gradient(135deg, #667eea, #764ba2);
        padding: 3rem;
        border-radius: 20px;
        color: white;
        text-align: center;
        margin: 1rem 0;
    }
    
    .footer {
        text-align: center;
        padding: 2rem;
        background: #f8f9fa;
        border-radius: 20px;
        margin-top: 2rem;
        color: #666;
    }
    
    .step-container {
        display: flex;
        justify-content: center;
        align-items: center;
        margin: 2rem 0;
    }
    .step {
        width: 40px;
        height: 40px;
        border-radius: 50%;
        background: #f0f0f0;
        display: flex;
        align-items: center;
        justify-content: center;
        font-weight: 600;
        color: #999;
        margin: 0 1rem;
    }
    .step.active {
        background: #667eea;
        color: white;
    }
    .step-line {
        width: 100px;
        height: 2px;
        background: #f0f0f0;
    }
    .step-line.active {
        background: #667eea;
    }
    
    @keyframes fadeIn {
        from { opacity: 0; transform: translateY(20px); }
        to { opacity: 1; transform: translateY(0); }
    }
    .fade-in {
        animation: fadeIn 0.8s ease-out;
    }
    
    @keyframes slideUp {
        from { opacity: 0; transform: translateY(30px); }
        to { opacity: 1; transform: translateY(0); }
    }
    .slide-up {
        animation: slideUp 0.8s ease-out;
    }
</style>
""", unsafe_allow_html=True)

# ==================== DARK MODE CSS ====================
if st.session_state.dark_mode:
    st.markdown("""
    <style>
        .main { background: #1a1a1a; color: #ffffff; }
        .stApp { background: #1a1a1a; }
        .login-container { background: #2d2d2d; border-color: #404040; }
        .login-header h2 { color: #667eea; }
        .login-header p { color: #b0b0b0; }
        .feature-card { background: #2d2d2d; border-color: #404040; }
        .feature-desc { color: #b0b0b0; }
        .stat-card { background: #2d2d2d; border-color: #404040; }
        .stat-label { color: #b0b0b0; }
        .app-title { color: #ffffff; }
        .footer { background: #2d2d2d; color: #b0b0b0; }
        h1, h2, h3, h4, h5, h6 { color: #ffffff; }
        p, li, .stMarkdown { color: #e0e0e0; }
        .stSelectbox label, .stTextInput label { color: #ffffff; }
        .step { background: #2d2d2d; color: #b0b0b0; }
        .step.active { background: #667eea; color: white; }
        .step-line { background: #404040; }
        .step-line.active { background: #667eea; }
    </style>
    """, unsafe_allow_html=True)

# ==================== VIVA: FORECAST FUNCTION - Polynomial Regression ====================
def forecast_sales(df, date_col, sales_col, periods=30):
    """Predict future sales using Polynomial Regression (Degree 2)"""
    try:
        # Prepare data for forecasting
        df_forecast = df.copy()
        df_forecast[date_col] = pd.to_datetime(df_forecast[date_col], dayfirst=True)
        df_forecast = df_forecast.sort_values(date_col)
        df_forecast['days'] = (df_forecast[date_col] - df_forecast[date_col].min()).dt.days
        df_forecast[sales_col] = pd.to_numeric(df_forecast[sales_col], errors='coerce')
        df_forecast = df_forecast.dropna(subset=[sales_col])
        
        if len(df_forecast) < 10:
            return None, "Need at least 10 data points for forecasting"
        
        # Create features (X = days, y = sales)
        X = df_forecast['days'].values.reshape(-1, 1)
        y = df_forecast[sales_col].values
        
        # Apply Polynomial Features (Degree 2) to capture non-linear patterns
        poly = PolynomialFeatures(degree=2)
        X_poly = poly.fit_transform(X)
        
        # Train Linear Regression model
        model = LinearRegression()
        model.fit(X_poly, y)
        
        # Predict future sales
        last_day = df_forecast['days'].max()
        future_days = np.arange(last_day + 1, last_day + periods + 1).reshape(-1, 1)
        future_days_poly = poly.transform(future_days)
        predictions = model.predict(future_days_poly)
        
        # Generate future dates
        last_date = df_forecast[date_col].max()
        future_dates = [last_date + pd.Timedelta(days=i+1) for i in range(periods)]
        
        # Calculate confidence interval (95%)
        residuals = y - model.predict(X_poly)
        std_residuals = np.std(residuals)
        
        return {
            'dates': future_dates,
            'predictions': predictions,
            'lower_bound': predictions - 1.96 * std_residuals,
            'upper_bound': predictions + 1.96 * std_residuals,
            'historical_dates': df_forecast[date_col].tolist(),
            'historical_values': df_forecast[sales_col].tolist()
        }, None
    except Exception as e:
        return None, str(e)

# ==================== VIVA: INSIGHTS FUNCTION - AI Business Insights ====================
def generate_insights(df, date_col, sales_col, category_col):
    """Generate AI-powered business insights from data"""
    insights = []
    try:
        sales_data = pd.to_numeric(df[sales_col], errors='coerce').dropna()
        total_sales = sales_data.sum()
        
        # Category insights - find top and low performers
        if category_col and category_col in df.columns:
            cat_sales = df.groupby(category_col)[sales_col].sum().sort_values(ascending=False)
            top_cat = cat_sales.index[0]
            top_pct = (cat_sales.iloc[0] / total_sales) * 100
            insights.append(f"Top Category: {top_cat} contributes {top_pct:.1f}% of total sales (₹{cat_sales.iloc[0]:,.2f})")
            
            if len(cat_sales) > 1:
                bottom_cat = cat_sales.index[-1]
                bottom_pct = (cat_sales.iloc[-1] / total_sales) * 100
                insights.append(f"Low Performer: {bottom_cat} only contributes {bottom_pct:.1f}% of sales")
        
        # Outlier detection using IQR method
        q1 = np.percentile(sales_data, 25)
        q3 = np.percentile(sales_data, 75)
        iqr = q3 - q1
        outliers = sales_data[(sales_data < q1 - 1.5*iqr) | (sales_data > q3 + 1.5*iqr)]
        if len(outliers) > 0:
            insights.append(f"Outliers Detected: Found {len(outliers)} unusual transactions. Highest: ₹{outliers.max():,.2f}")
        
        # Seasonal insights - find best and worst months
        if date_col and date_col in df.columns:
            df_trend = df.copy()
            df_trend[date_col] = pd.to_datetime(df_trend[date_col], dayfirst=True)
            df_trend['month'] = df_trend[date_col].dt.month_name()
            monthly_sales = df_trend.groupby('month')[sales_col].sum()
            best_month = monthly_sales.idxmax()
            insights.append(f"Best Month: {best_month} with ₹{monthly_sales.max():,.2f} in sales")
            
            if len(monthly_sales) > 1:
                worst_month = monthly_sales.idxmin()
                insights.append(f"Worst Month: {worst_month} with ₹{monthly_sales.min():,.2f} in sales")
        
        # Customer insights - top customers
        customer_cols = [col for col in df.columns if any(x in col.lower() for x in ['customer', 'client', 'buyer'])]
        if customer_cols:
            cust_col = customer_cols[0]
            top_customers = df.groupby(cust_col)[sales_col].sum().nlargest(5)
            insights.append(f"Top 5 Customers contribute ₹{top_customers.sum():,.2f} ({(top_customers.sum()/total_sales)*100:.1f}% of total)")
        
        return insights
    except Exception as e:
        return [f"Error generating insights: {str(e)}"]

# ==================== VIVA: MAP FUNCTION - Geographic Visualization ====================
def create_sales_map(df, location_col, sales_col):
    """Create interactive geographic map with sales bubbles"""
    try:
        # Pre-defined coordinates for Indian cities
        location_coords = {
            'Mumbai': {'lat': 19.0760, 'lon': 72.8777},
            'Delhi': {'lat': 28.7041, 'lon': 77.1025},
            'Bangalore': {'lat': 12.9716, 'lon': 77.5946},
            'Chennai': {'lat': 13.0827, 'lon': 80.2707},
            'Kolkata': {'lat': 22.5726, 'lon': 88.3639},
            'Hyderabad': {'lat': 17.3850, 'lon': 78.4867},
            'Pune': {'lat': 18.5204, 'lon': 73.8567},
            'Ahmedabad': {'lat': 23.0225, 'lon': 72.5714},
            'Jaipur': {'lat': 26.9124, 'lon': 75.7873},
            'Lucknow': {'lat': 26.8467, 'lon': 80.9462},
            'North': {'lat': 28.6139, 'lon': 77.2090},
            'South': {'lat': 12.9716, 'lon': 77.5946},
            'East': {'lat': 22.5726, 'lon': 88.3639},
            'West': {'lat': 19.0760, 'lon': 72.8777},
            'Central': {'lat': 23.2599, 'lon': 77.4126}
        }
        
        # Group sales by location
        map_data = df.groupby(location_col)[sales_col].sum().reset_index()
        map_data['lat'] = map_data[location_col].map(lambda x: location_coords.get(x, {'lat': 20.5937, 'lon': 78.9629})['lat'])
        map_data['lon'] = map_data[location_col].map(lambda x: location_coords.get(x, {'lat': 20.5937, 'lon': 78.9629})['lon'])
        map_data['size'] = map_data[sales_col] / map_data[sales_col].max() * 100
        
        # Create map using Plotly Mapbox
        fig = px.scatter_mapbox(
            map_data,
            lat='lat', lon='lon',
            size='size',
            color=sales_col,
            hover_name=location_col,
            hover_data={sales_col: ':,.2f'},
            color_continuous_scale='Viridis',
            size_max=50,
            zoom=4,
            title=f"Sales Distribution by {location_col}",
            mapbox_style="carto-positron"
        )
        
        fig.update_layout(margin={"r":0,"t":40,"l":0,"b":0}, height=600)
        return fig, None
    except Exception as e:
        return None, str(e)

# ==================== HTML REPORT FUNCTION ====================
def create_html_report(df, date_col, sales_col, category_col, title, company):
    """Generate professional HTML report"""
    sales_available = False
    if sales_col and sales_col in df.columns:
        try:
            sales_data = pd.to_numeric(df[sales_col], errors='coerce').dropna()
            if len(sales_data) > 0:
                total_sales = sales_data.sum()
                avg_sales = sales_data.mean()
                max_sales = sales_data.max()
                min_sales = sales_data.min()
                sales_available = True
        except:
            sales_available = False
    
    html = f"""
    <!DOCTYPE html>
    <html>
    <head>
        <title>{title}</title>
        <style>
            body {{ font-family: Arial, sans-serif; margin: 40px; background: #f5f5f5; }}
            .container {{ max-width: 1200px; margin: 0 auto; background: white; padding: 30px; border-radius: 20px; }}
            .header {{ background: linear-gradient(135deg, #667eea, #764ba2); color: white; padding: 30px; text-align: center; border-radius: 15px; margin-bottom: 30px; }}
            .section {{ margin: 30px 0; padding: 20px; border: 1px solid #e0e0e0; border-radius: 10px; }}
            h2 {{ color: #667eea; }}
            .metric-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 20px; }}
            .metric-card {{ background: #f8f9fa; padding: 20px; text-align: center; border-radius: 10px; }}
            .metric-value {{ font-size: 24px; font-weight: bold; color: #667eea; }}
            table {{ width: 100%; border-collapse: collapse; margin: 20px 0; }}
            th {{ background: #667eea; color: white; padding: 12px; }}
            td {{ padding: 10px; border: 1px solid #ddd; }}
            .footer {{ text-align: center; margin-top: 30px; color: #999; }}
        </style>
    </head>
    <body>
        <div class="container">
            <div class="header">
                <h1>{title}</h1>
                <h3>{company}</h3>
                <p>Generated on: {datetime.now().strftime('%d %B %Y at %I:%M %p')}</p>
            </div>
            
            <div class="section">
                <h2>Dataset Overview</h2>
                <div class="metric-grid">
                    <div class="metric-card">
                        <div class="metric-value">{df.shape[0]:,}</div>
                        <div>Total Records</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">{df.shape[1]}</div>
                        <div>Total Columns</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">{df.isna().sum().sum()}</div>
                        <div>Missing Values</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">{df.duplicated().sum()}</div>
                        <div>Duplicates</div>
                    </div>
                </div>
            </div>
    """
    
    if sales_available:
        html += f"""
            <div class="section">
                <h2>Sales Performance</h2>
                <div class="metric-grid">
                    <div class="metric-card">
                        <div class="metric-value">₹{total_sales:,.2f}</div>
                        <div>Total Sales</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">₹{avg_sales:,.2f}</div>
                        <div>Average Sale</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">₹{max_sales:,.2f}</div>
                        <div>Maximum Sale</div>
                    </div>
                    <div class="metric-card">
                        <div class="metric-value">₹{min_sales:,.2f}</div>
                        <div>Minimum Sale</div>
                    </div>
                </div>
            </div>
        """
    
    if category_col and sales_col and category_col in df.columns and sales_available:
        cat_data = df.groupby(category_col)[sales_col].sum().sort_values(ascending=False).head(10)
        html += f"""
            <div class="section">
                <h2>Top 10 {category_col} by Sales</h2>
                <table>
                    <tr>
                        <th>{category_col}</th>
                        <th>Total Sales (₹)</th>
                        <th>% of Total</th>
                    </tr>
        """
        for cat, val in cat_data.items():
            pct = (val / total_sales) * 100
            html += f"<tr><td>{cat}</td><td>₹{val:,.2f}</td><td>{pct:.1f}%</td></tr>"
        html += "</table></div>"
    
    html += f"""
            <div class="section">
                <h2>Data Preview</h2>
                {df.head(10).to_html()}
            </div>
            
            <div class="footer">
                <p>Generated by Auto Sales Analyzer Pro | Final Year Project</p>
            </div>
        </div>
    </body>
    </html>
    """
    return html

# ==================== VIVA: LOGIN PAGE FUNCTION ====================
def show_login_page():
    """Display login, registration, and forgot password pages"""
    st.markdown('<div class="app-title fade-in">Automated Sales Data Analysis System</div>', unsafe_allow_html=True)
    
    col1, col2, col3 = st.columns([1, 2, 1])
    
    with col2:
        if st.session_state.show_login:
            # Login Form
            st.markdown("""
            <div class="login-container slide-up">
                <div class="login-header">
                    <h2>Welcome Back! 👋</h2>
                    <p>Secure login to your sales analyzer</p>
                </div>
            """, unsafe_allow_html=True)
            
            with st.form("login_form"):
                username = st.text_input("Username", placeholder="Enter your username")
                password = st.text_input("Password", type="password", placeholder="Enter your password")
                
                col1, col2 = st.columns(2)
                with col1:
                    login_btn = st.form_submit_button("Login", use_container_width=True)
                with col2:
                    register_btn = st.form_submit_button("Register", use_container_width=True)
                
                forgot_col1, forgot_col2, forgot_col3 = st.columns([1,2,1])
                with forgot_col2:
                    if st.form_submit_button("Forgot Password?", use_container_width=True):
                        st.session_state.show_login = False
                        st.session_state.show_forgot = True
                        st.rerun()
            
            if login_btn:
                if username and password:
                    ip_address = "192.168.1.1"
                    success, message = verify_user(username, password, ip_address)
                    if success:
                        st.session_state.logged_in = True
                        st.session_state.username = username
                        st.session_state.show_login = False
                        st.success(message)
                        time.sleep(1)
                        st.rerun()
                    else:
                        st.error(message)
                        st.session_state.login_attempts += 1
                else:
                    st.warning("Please enter username and password")
            
            if register_btn:
                st.session_state.show_login = False
                st.session_state.show_register = True
                st.rerun()
            
            st.markdown("</div>", unsafe_allow_html=True)
        
        elif st.session_state.show_register:
            # Registration Form
            st.markdown("""
            <div class="login-container slide-up">
                <div class="login-header">
                    <h2>Create Account 🚀</h2>
                    <p>Join us to start analyzing sales</p>
                </div>
            """, unsafe_allow_html=True)
            
            with st.form("register_form"):
                full_name = st.text_input("Full Name", placeholder="Enter your full name")
                email = st.text_input("Email", placeholder="Enter your email")
                new_username = st.text_input("Username", placeholder="Choose a username")
                new_password = st.text_input("Password", type="password", placeholder="Choose a password")
                confirm_password = st.text_input("Confirm Password", type="password", placeholder="Confirm your password")
                
                # Password strength indicator
                if new_password:
                    is_strong, msg = validate_password_strength(new_password)
                    if is_strong:
                        st.markdown('<div class="password-strength strength-strong">✓ Strong password</div>', unsafe_allow_html=True)
                    elif len(new_password) >= 8:
                        st.markdown('<div class="password-strength strength-medium">⚠️ Medium password</div>', unsafe_allow_html=True)
                    else:
                        st.markdown('<div class="password-strength strength-weak">✗ Weak password</div>', unsafe_allow_html=True)
                    st.caption(msg)
                
                col1, col2 = st.columns(2)
                with col1:
                    register_btn = st.form_submit_button("Register", use_container_width=True)
                with col2:
                    back_btn = st.form_submit_button("Back to Login", use_container_width=True)
            
            if register_btn:
                if full_name and email and new_username and new_password and confirm_password:
                    if new_password != confirm_password:
                        st.error("Passwords do not match!")
                    else:
                        success, message = add_user(new_username, new_password, email, full_name)
                        if success:
                            st.success(message)
                            st.session_state.show_login = True
                            st.session_state.show_register = False
                            time.sleep(1)
                            st.rerun()
                        else:
                            st.error(message)
                else:
                    st.warning("Please fill all fields")
            
            if back_btn:
                st.session_state.show_login = True
                st.session_state.show_register = False
                st.rerun()
            
            st.markdown("</div>", unsafe_allow_html=True)
        
        elif st.session_state.show_forgot:
            # Forgot Password Form
            st.markdown("""
            <div class="login-container slide-up">
                <div class="login-header">
                    <h2>Reset Password 🔐</h2>
                    <p>Enter your email to reset password</p>
                </div>
            """, unsafe_allow_html=True)
            
            with st.form("forgot_form"):
                reset_email = st.text_input("Email", placeholder="Enter your registered email")
                
                col1, col2 = st.columns(2)
                with col1:
                    reset_btn = st.form_submit_button("Send Reset Link", use_container_width=True)
                with col2:
                    back_btn = st.form_submit_button("Back to Login", use_container_width=True)
            
            if reset_btn:
                if reset_email:
                    if validate_email(reset_email):
                        success, token = generate_reset_token(reset_email)
                        if success:
                            st.success(f"Password reset link sent to {reset_email}")
                            st.info(f"Demo token: {token}")
                            st.session_state.show_login = True
                            st.session_state.show_forgot = False
                            time.sleep(2)
                            st.rerun()
                        else:
                            st.error(token)
                    else:
                        st.error("Invalid email format")
                else:
                    st.warning("Please enter your email")
            
            if back_btn:
                st.session_state.show_login = True
                st.session_state.show_forgot = False
                st.rerun()
            
            st.markdown("</div>", unsafe_allow_html=True)

# ==================== VIVA: MAIN APP FUNCTION ====================
def main_app():
    """Main application after successful login"""
    user_stats = get_user_stats(st.session_state.username)
    
    # Sidebar with user info and settings
    with st.sidebar:
        st.markdown(f"## Welcome, {st.session_state.username}! 👋")
        if user_stats:
            created = user_stats[0][:10] if user_stats[0] else 'N/A'
            last = user_stats[1][:16] if user_stats[1] else 'First time'
            st.caption(f"Member since: {created}")
            st.caption(f"Last login: {last}")
        st.markdown("---")
        
        # Theme toggle
        st.markdown("### Theme")
        col1, col2 = st.columns(2)
        with col1:
            if st.button("Light", use_container_width=True):
                st.session_state.dark_mode = False
                st.rerun()
        with col2:
            if st.button("Dark", use_container_width=True):
                st.session_state.dark_mode = True
                st.rerun()
        
        st.markdown("---")
        
        # Logout button
        if st.button("Logout", use_container_width=True):
            st.session_state.logged_in = False
            st.session_state.username = None
            st.session_state.step = 1
            st.session_state.df = None
            st.session_state.cleaned_df = None
            st.session_state.show_login = True
            st.session_state.show_register = False
            st.session_state.show_forgot = False
            st.rerun()
        
        st.markdown("---")
        
        # Progress indicator
        st.markdown("### Progress")
        steps = ["Welcome", "Upload", "Analysis"]
        for i, step_name in enumerate(steps, 1):
            if st.session_state.step == i:
                st.markdown(f"**→ Step {i}: {step_name}**")
            else:
                st.markdown(f"Step {i}: {step_name}")
        
        st.markdown("---")
        st.markdown("### About")
        st.markdown("Final Year Project\nv5.0")

    # Main title
    st.markdown('<div class="app-title fade-in">Automated Sales Data Analysis System</div>', unsafe_allow_html=True)

    # Step indicator (visual progress bar)
    col1, col2, col3, col4, col5 = st.columns([1,2,1,2,1])
    with col1:
        st.markdown(f'<div class="step {"active" if st.session_state.step >= 1 else ""}">1</div>', unsafe_allow_html=True)
    with col2:
        st.markdown(f'<div class="step-line {"active" if st.session_state.step >= 2 else ""}"></div>', unsafe_allow_html=True)
    with col3:
        st.markdown(f'<div class="step {"active" if st.session_state.step >= 2 else ""}">2</div>', unsafe_allow_html=True)
    with col4:
        st.markdown(f'<div class="step-line {"active" if st.session_state.step >= 3 else ""}"></div>', unsafe_allow_html=True)
    with col5:
        st.markdown(f'<div class="step {"active" if st.session_state.step >= 3 else ""}">3</div>', unsafe_allow_html=True)

    st.markdown("<br>", unsafe_allow_html=True)

    # ==================== STEP 1: VIVA - WELCOME PAGE ====================
    if st.session_state.step == 1:
        col1, col2, col3 = st.columns([1,2,1])
        with col2:
            st.markdown("""
            <div class="welcome-card fade-in">
                <h1 style="color: white;">Welcome!</h1>
                <p style="font-size: 1.2rem; margin: 2rem 0;">
                    Automated Sales data Analysis System<br>
                    Upload Data • Auto Clean • Visualize • Export
                </p>
                <div style="background: rgba(255,255,255,0.2); padding: 1rem; border-radius: 10px;">
                    <p style="color: white;">Supported: CSV, Excel</p>
                </div>
            </div>
            """, unsafe_allow_html=True)
            
            # Features grid
            st.markdown("## Features")
            col_a, col_b, col_c = st.columns(3)
            
            with col_a:
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Auto Clean</div>
                    <div class="feature-desc">Remove duplicates<br>Fix missing values</div>
                </div>
                """, unsafe_allow_html=True)
                
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Charts</div>
                    <div class="feature-desc">Line • Bar • Pie • Box • Heatmap • Scatter • Funnel</div>
                </div>
                """, unsafe_allow_html=True)
            
            with col_b:
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Forecast</div>
                    <div class="feature-desc">Predict future sales<br>Confidence intervals</div>
                </div>
                """, unsafe_allow_html=True)
                
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Maps</div>
                    <div class="feature-desc">Geographic view<br>Sales by location</div>
                </div>
                """, unsafe_allow_html=True)
            
            with col_c:
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Insights</div>
                    <div class="feature-desc">AI analysis<br>Smart recommendations</div>
                </div>
                """, unsafe_allow_html=True)
                
                st.markdown("""
                <div class="feature-card">
                    <div class="feature-title">Export</div>
                    <div class="feature-desc">CSV • Excel • JSON • HTML • Complete Report</div>
                </div>
                """, unsafe_allow_html=True)
            
            col1, col2, col3 = st.columns([1,2,1])
            with col2:
                if st.button("START ANALYSIS", use_container_width=True):
                    st.session_state.step = 2
                    st.rerun()

    # ==================== STEP 2: VIVA - FILE UPLOAD PAGE ====================
    elif st.session_state.step == 2:
        st.markdown("## Upload Data")
        st.markdown("Choose CSV or Excel file")
        
        col1, col2, col3 = st.columns([1,2,1])
        with col2:
            uploaded_file = st.file_uploader("", type=['csv','xlsx','xls'])
            
            if uploaded_file:
                try:
                    # Load file with encoding handling
                    if uploaded_file.name.endswith('.csv'):
                        try:
                            st.session_state.df = pd.read_csv(uploaded_file, encoding='utf-8')
                        except UnicodeDecodeError:
                            try:
                                uploaded_file.seek(0)
                                st.session_state.df = pd.read_csv(uploaded_file, encoding='ISO-8859-1')
                            except UnicodeDecodeError:
                                uploaded_file.seek(0)
                                st.session_state.df = pd.read_csv(uploaded_file, encoding='latin1')
                    else:
                        st.session_state.df = pd.read_excel(uploaded_file)
                    
                    # Remove Unnamed columns (from Excel exports)
                    st.session_state.df = st.session_state.df.loc[:, ~st.session_state.df.columns.str.contains('^Unnamed')]
                    st.session_state.cleaned_df = st.session_state.df.copy()
                    
                    st.success("File loaded successfully!")
                    st.markdown("### Preview")
                    st.dataframe(st.session_state.df.head())
                    
                    col1, col2 = st.columns(2)
                    with col1:
                        st.info(f"Total Rows: {st.session_state.df.shape[0]}")
                    with col2:
                        st.info(f"Total Columns: {st.session_state.df.shape[1]}")
                    
                    if st.button("START ANALYSIS", use_container_width=True):
                        st.session_state.step = 3
                        st.rerun()
                        
                except Exception as e:
                    st.error(f"Error loading file: {e}")
            
            if st.button("← Back to Welcome"):
                st.session_state.step = 1
                st.rerun()

    # ==================== STEP 3: VIVA - ANALYSIS DASHBOARD ====================
    elif st.session_state.step == 3:
        df = st.session_state.cleaned_df
        
        # Remove any remaining Unnamed columns
        df = df.loc[:, ~df.columns.str.contains('^Unnamed')]
        st.session_state.cleaned_df = df
        
        # ==================== VIVA: QUICK STATISTICS OVERVIEW ====================
        st.markdown("## Overview")
        col1, col2, col3, col4 = st.columns(4)
        
        with col1:
            st.markdown(f"""
            <div class="stat-card">
                <div class="stat-label">Total Rows</div>
                <div class="stat-value">{df.shape[0]:,}</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col2:
            st.markdown(f"""
            <div class="stat-card">
                <div class="stat-label">Total Columns</div>
                <div class="stat-value">{df.shape[1]}</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col3:
            missing = df.isna().sum().sum()
            st.markdown(f"""
            <div class="stat-card">
                <div class="stat-label">Missing Values</div>
                <div class="stat-value">{missing}</div>
            </div>
            """, unsafe_allow_html=True)
        
        with col4:
            duplicates = df.duplicated().sum()
            st.markdown(f"""
            <div class="stat-card">
                <div class="stat-label">Duplicate Rows</div>
                <div class="stat-value">{duplicates}</div>
            </div>
            """, unsafe_allow_html=True)
        
        # ==================== VIVA: DATA CLEANING WITH DETAILED MISSING VALUES & DUPLICATES ====================
        with st.expander("🧹 Data Cleaning Tools", expanded=False):
            st.markdown("### Clean Your Data")
            
            # ==================== VIVA: MISSING VALUES DETAILED ANALYSIS ====================
            st.markdown("#### 📊 Missing Values Analysis")
            missing_data = df.isna().sum()
            missing_cols = missing_data[missing_data > 0]
            
            if len(missing_cols) > 0:
                st.warning(f"⚠️ Found {missing_data.sum()} missing values in {len(missing_cols)} columns")
                
                # Show which columns have missing values
                missing_df = pd.DataFrame({
                    'Column': missing_cols.index,
                    'Missing Count': missing_cols.values,
                    'Missing Percentage': (missing_cols.values / len(df)) * 100
                })
                st.dataframe(missing_df.style.format({'Missing Percentage': '{:.1f}%'}), use_container_width=True)
                
                # Show rows with missing values
                with st.expander("🔍 View Rows with Missing Values"):
                    rows_with_missing = df[df.isna().any(axis=1)]
                    st.write(f"Total rows with missing values: {len(rows_with_missing)}")
                    st.dataframe(rows_with_missing, use_container_width=True)
            else:
                st.success("✅ No missing values found in your data!")
            
            st.markdown("---")
            
            # ==================== VIVA: DUPLICATES DETAILED ANALYSIS ====================
            st.markdown("#### 🔄 Duplicate Rows Analysis")
            duplicate_count = df.duplicated().sum()
            
            if duplicate_count > 0:
                st.warning(f"⚠️ Found {duplicate_count} duplicate rows")
                
                # Show duplicate rows
                with st.expander("🔍 View Duplicate Rows"):
                    duplicate_rows = df[df.duplicated(keep='first')]
                    st.write(f"Total duplicate rows: {len(duplicate_rows)}")
                    st.dataframe(duplicate_rows, use_container_width=True)
                    
                    # Show first occurrence vs duplicates
                    st.markdown("**First occurrence vs Duplicates:**")
                    duplicate_comparison = df[df.duplicated(keep=False)].sort_values(by=df.columns[0])
                    st.dataframe(duplicate_comparison, use_container_width=True)
            else:
                st.success("✅ No duplicate rows found in your data!")
            
            st.markdown("---")
            
            # ==================== VIVA: CLEANING ACTIONS ====================
            col1, col2, col3 = st.columns(3)
            
            with col1:
                st.markdown("**Remove Duplicates**")
                if st.button("🗑️ Remove Duplicate Rows", use_container_width=True):
                    before = len(df)
                    df = df.drop_duplicates()
                    after = len(df)
                    st.session_state.cleaned_df = df
                    st.success(f"✅ Removed {before - after} duplicate rows!")
                    st.rerun()
            
            with col2:
                st.markdown("**Handle Missing Values**")
                missing_method = st.selectbox(
                    "Method",
                    ["Remove rows", "Fill with 0", "Fill with mean", "Fill with forward value"],
                    key="missing_method"
                )
                if st.button("Apply", use_container_width=True):
                    if missing_method == "Remove rows":
                        before = len(df)
                        df = df.dropna()
                        after = len(df)
                        st.success(f"Removed {before - after} rows with missing values")
                    elif missing_method == "Fill with 0":
                        df = df.fillna(0)
                        st.success("Filled missing values with 0")
                    elif missing_method == "Fill with mean":
                        numeric_cols = df.select_dtypes(include=[np.number]).columns
                        for col in numeric_cols:
                            df[col] = df[col].fillna(df[col].mean())
                        st.success("Filled missing numeric values with mean")
                    else:
                        df = df.fillna(method='ffill')
                        st.success("Filled with forward values")
                    st.session_state.cleaned_df = df
                    st.rerun()
            
            with col3:
                st.markdown("**Data Types**")
                if st.button("🔢 Convert to Numeric", use_container_width=True):
                    for col in df.columns:
                        if df[col].dtype == 'object':
                            try:
                                df[col] = pd.to_numeric(df[col], errors='coerce')
                            except:
                                pass
                    st.success("Converted numeric columns")
                    st.session_state.cleaned_df = df
                    st.rerun()
        
        # ==================== VIVA: COLUMN SELECTION ====================
        st.markdown("## Analysis Settings")
        
        col1, col2, col3 = st.columns(3)
        
        with col1:
            date_cols = ['None'] + [col for col in df.columns if any(x in col.lower() for x in ['date','day','month','year','time'])]
            date_col = st.selectbox("Select Date Column", date_cols, key="date_sel")
            if date_col == "None":
                date_col = None
        
        with col2:
            numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
            text_cols = [col for col in df.columns if any(x in col.lower() for x in ['sales','revenue','amount','price','profit','total'])]
            sales_cols = list(dict.fromkeys(numeric_cols + text_cols))
            if not sales_cols:
                sales_cols = df.columns.tolist()
            sales_col = st.selectbox("Select Sales Column", sales_cols, key="sales_sel")
        
        with col3:
            cat_cols = ['None'] + [col for col in df.columns if any(x in col.lower() for x in ['category','product','type','region','city','country','department'])]
            category_col = st.selectbox("Select Category Column (Optional)", cat_cols, key="cat_sel")
            if category_col == "None":
                category_col = None
        
        # ==================== VIVA: MAIN TABS ====================
        tab1, tab2, tab3, tab4, tab5, tab6, tab7 = st.tabs([
            "📊 Visualizations", "🏆 Top Performers", "📈 Statistics", 
            "🔮 Forecast", "🗺️ Maps", "💡 Insights", "📥 Export"
        ])
        
        # ==================== TAB 1: VIVA - 7 CHARTS ====================
        with tab1:
            st.markdown("### 📊 Interactive Dashboard")
            
            viz_tabs = st.tabs([
                "📈 Line Chart", "📊 Bar Chart", "🥧 Pie Chart", "📦 Box Plot", 
                "🔥 Heatmap", "🔵 Scatter Plot", "🔻 Funnel Chart"
            ])
            
            # Line Chart
            with viz_tabs[0]:
                if date_col and sales_col and date_col in df.columns and sales_col in df.columns:
                    try:
                        df_viz = df.copy()
                        df_viz[date_col] = pd.to_datetime(df_viz[date_col], dayfirst=True)
                        df_viz = df_viz.sort_values(date_col)
                        
                        fig = px.line(df_viz, x=date_col, y=sales_col, 
                                     title=f"{sales_col} Trend Over Time",
                                     template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        fig.update_layout(height=500)
                        st.plotly_chart(fig, use_container_width=True)
                        
                        if st.checkbox("Show Moving Average"):
                            window = st.slider("Moving Average Window", 2, 30, 7)
                            df_viz[f'MA_{window}'] = df_viz[sales_col].rolling(window=window, min_periods=1).mean()
                            fig2 = px.line(df_viz, x=date_col, y=[sales_col, f'MA_{window}'], 
                                          title=f"Sales with {window}-Day Moving Average",
                                          template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                            fig2.update_layout(height=500)
                            st.plotly_chart(fig2, use_container_width=True)
                    except Exception as e:
                        st.error(f"Error: {e}")
                else:
                    st.info("Select Date and Sales columns to view line chart")
            
            # Bar Chart
            with viz_tabs[1]:
                if category_col and sales_col and category_col in df.columns:
                    try:
                        cat_data = df.groupby(category_col)[sales_col].sum().reset_index()
                        cat_data = cat_data.sort_values(sales_col, ascending=False).head(15)
                        
                        fig = px.bar(cat_data, x=category_col, y=sales_col,
                                    title=f"Top 15 {category_col} by {sales_col}",
                                    color=sales_col,
                                    color_continuous_scale='Viridis',
                                    template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        fig.update_layout(height=500)
                        st.plotly_chart(fig, use_container_width=True)
                    except:
                        st.info("Could not create bar chart")
                else:
                    st.info("Select Category and Sales columns to view bar chart")
            
            # Pie Chart
            with viz_tabs[2]:
                if category_col and sales_col and category_col in df.columns:
                    try:
                        pie_data = df.groupby(category_col)[sales_col].sum().reset_index()
                        pie_data = pie_data.sort_values(sales_col, ascending=False)
                        
                        if len(pie_data) > 7:
                            other_sum = pie_data.iloc[6:][sales_col].sum()
                            pie_data = pie_data.head(6)
                            pie_data.loc[len(pie_data)] = ['Others', other_sum]
                        
                        fig = px.pie(pie_data, values=sales_col, names=category_col,
                                    title=f"Sales Distribution by {category_col}",
                                    hole=0.3,
                                    template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        fig.update_layout(height=500)
                        st.plotly_chart(fig, use_container_width=True)
                    except:
                        st.info("Could not create pie chart")
                else:
                    st.info("Select Category and Sales columns to view pie chart")
            
            # Box Plot
            with viz_tabs[3]:
                if sales_col and sales_col in df.columns:
                    try:
                        sales_data = pd.to_numeric(df[sales_col], errors='coerce').dropna()
                        
                        if len(sales_data) > 0:
                            col1, col2, col3, col4, col5 = st.columns(5)
                            with col1:
                                st.metric("Minimum", f"₹{sales_data.min():,.0f}")
                            with col2:
                                st.metric("Q1 (25%)", f"₹{np.percentile(sales_data, 25):,.0f}")
                            with col3:
                                st.metric("Median (50%)", f"₹{np.percentile(sales_data, 50):,.0f}")
                            with col4:
                                st.metric("Q3 (75%)", f"₹{np.percentile(sales_data, 75):,.0f}")
                            with col5:
                                st.metric("Maximum", f"₹{sales_data.max():,.0f}")
                            
                            if category_col and category_col in df.columns:
                                fig = px.box(df, x=category_col, y=sales_col,
                                           title=f"Sales Distribution by {category_col}",
                                           points="outliers",
                                           color=category_col,
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                            else:
                                fig = go.Figure()
                                fig.add_trace(go.Box(
                                    y=sales_data,
                                    name=sales_col,
                                    boxmean='sd',
                                    marker_color='#667eea',
                                    boxpoints='outliers',
                                    jitter=0.3,
                                    pointpos=-1.8
                                ))
                                
                                q1 = np.percentile(sales_data, 25)
                                q3 = np.percentile(sales_data, 75)
                                median = np.median(sales_data)
                                mean = np.mean(sales_data)
                                
                                fig.add_annotation(
                                    x=0, y=median,
                                    text=f"Median: ₹{median:,.0f}",
                                    showarrow=True,
                                    arrowhead=1,
                                    ax=40, ay=-40
                                )
                                
                                fig.add_annotation(
                                    x=0, y=mean,
                                    text=f"Mean: ₹{mean:,.0f}",
                                    showarrow=True,
                                    arrowhead=1,
                                    ax=40, ay=40,
                                    font=dict(color="red")
                                )
                            
                            fig.update_layout(height=500)
                            st.plotly_chart(fig, use_container_width=True)
                        else:
                            st.warning("No valid numeric data found")
                    except Exception as e:
                        st.error(f"Error creating box plot: {e}")
                else:
                    st.info("Select a Sales column to view box plot")
            
            # Heatmap
            with viz_tabs[4]:
                numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
                if len(numeric_cols) > 1:
                    try:
                        corr = df[numeric_cols].corr()
                        fig = px.imshow(corr,
                                      text_auto=True,
                                      aspect="auto",
                                      title="Correlation Between Numeric Variables",
                                      color_continuous_scale='RdBu_r',
                                      template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        fig.update_layout(height=500)
                        st.plotly_chart(fig, use_container_width=True)
                    except:
                        st.info("Could not create heatmap")
                else:
                    st.info("Need at least 2 numeric columns for correlation heatmap")
            
            # Scatter Plot
            with viz_tabs[5]:
                numeric_cols = df.select_dtypes(include=[np.number]).columns.tolist()
                
                if len(numeric_cols) >= 2:
                    col1, col2 = st.columns(2)
                    with col1:
                        x_scatter = st.selectbox("X Axis (Independent)", numeric_cols, key="scatter_x")
                    with col2:
                        y_scatter = st.selectbox("Y Axis (Dependent)", numeric_cols, key="scatter_y", 
                                                index=min(1, len(numeric_cols)-1))
                    
                    color_options = ['None'] + [col for col in df.columns if df[col].dtype == 'object']
                    color_scatter = st.selectbox("Color by (optional)", color_options, key="scatter_color")
                    
                    size_options = ['None'] + numeric_cols
                    size_scatter = st.selectbox("Size by (optional)", size_options, key="scatter_size")
                    
                    try:
                        if color_scatter == 'None' and size_scatter == 'None':
                            fig = px.scatter(df, x=x_scatter, y=y_scatter,
                                           title=f"{y_scatter} vs {x_scatter}",
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        elif color_scatter != 'None' and size_scatter == 'None':
                            fig = px.scatter(df, x=x_scatter, y=y_scatter, color=color_scatter,
                                           title=f"{y_scatter} vs {x_scatter} by {color_scatter}",
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        elif color_scatter == 'None' and size_scatter != 'None':
                            fig = px.scatter(df, x=x_scatter, y=y_scatter, size=size_scatter,
                                           title=f"{y_scatter} vs {x_scatter} (size: {size_scatter})",
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        else:
                            fig = px.scatter(df, x=x_scatter, y=y_scatter, color=color_scatter, size=size_scatter,
                                           title=f"{y_scatter} vs {x_scatter} by {color_scatter}",
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        
                        fig.update_layout(height=500)
                        
                        if st.checkbox("Add Trend Line"):
                            fig = px.scatter(df, x=x_scatter, y=y_scatter, 
                                           trendline="ols",
                                           title=f"{y_scatter} vs {x_scatter} with Trend Line",
                                           template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        
                        st.plotly_chart(fig, use_container_width=True)
                        
                        corr_value = df[x_scatter].corr(df[y_scatter])
                        st.info(f"📊 Correlation coefficient: {corr_value:.3f} " + 
                               ("(Strong positive)" if corr_value > 0.7 else
                                "(Strong negative)" if corr_value < -0.7 else
                                "(Weak correlation)"))
                        
                    except Exception as e:
                        st.error(f"Error creating scatter plot: {e}")
                else:
                    st.info("Need at least 2 numeric columns for scatter plot")
            
            # Funnel Chart
            with viz_tabs[6]:
                if category_col and sales_col and category_col in df.columns:
                    try:
                        funnel_data = df.groupby(category_col)[sales_col].agg(['sum', 'count']).reset_index()
                        funnel_data.columns = [category_col, 'Total Sales', 'Number of Transactions']
                        funnel_data = funnel_data.sort_values('Total Sales', ascending=False)
                        
                        funnel_type = st.radio("Funnel Type", ["By Sales Value", "By Transaction Count"], horizontal=True)
                        
                        if funnel_type == "By Sales Value":
                            y_value = 'Total Sales'
                            title = f"Sales Funnel - {category_col} by Revenue"
                        else:
                            y_value = 'Number of Transactions'
                            title = f"Sales Funnel - {category_col} by Volume"
                        
                        fig = px.funnel(funnel_data, x=y_value, y=category_col,
                                       title=title,
                                       template="plotly_white" if not st.session_state.dark_mode else "plotly_dark")
                        
                        fig.update_layout(height=500)
                        st.plotly_chart(fig, use_container_width=True)
                        
                        with st.expander("View Funnel Data"):
                            st.dataframe(funnel_data.style.format({
                                'Total Sales': '₹{:,.2f}',
                                'Number of Transactions': '{:,.0f}'
                            }), use_container_width=True)
                        
                        st.markdown("#### 💡 Business Insights")
                        top_cat = funnel_data.iloc[0][category_col]
                        top_value = funnel_data.iloc[0][y_value]
                        bottom_cat = funnel_data.iloc[-1][category_col]
                        bottom_value = funnel_data.iloc[-1][y_value]
                        
                        st.info(f"• **Top Stage:** '{top_cat}' leads with {top_value:,.0f} " + 
                               ("in sales" if y_value == 'Total Sales' else "transactions"))
                        
                        drop_off = ((top_value - bottom_value) / top_value) * 100
                        st.warning(f"• **Drop-off Rate:** {drop_off:.1f}% from top to bottom")
                        
                        if drop_off > 50:
                            st.error("⚠️ **High drop-off detected!** Consider investigating why lower stages are underperforming.")
                        
                    except Exception as e:
                        st.error(f"Error creating funnel chart: {e}")
                else:
                    st.info("Select Category and Sales columns to view funnel chart")
        
        # ==================== TAB 2: VIVA - TOP PERFORMERS ====================
        with tab2:
            st.subheader("🏆 Top Performers Analysis")
            
            if sales_col and sales_col in df.columns:
                if category_col and category_col in df.columns:
                    st.markdown("### Top Products")
                    try:
                        top_products = df.groupby(category_col)[sales_col].sum().sort_values(ascending=False).head(10).reset_index()
                        top_products.columns = [category_col, 'Total Sales']
                        st.dataframe(top_products.style.format({'Total Sales': '₹{:,.2f}'}), use_container_width=True)
                    except:
                        st.info("Could not load product data")
                
                cust_cols = [col for col in df.columns if any(x in col.lower() for x in ['customer','client','name','buyer'])]
                if cust_cols:
                    st.markdown("### Top Customers")
                    try:
                        cust_col = cust_cols[0]
                        top_cust = df.groupby(cust_col)[sales_col].sum().sort_values(ascending=False).head(10).reset_index()
                        top_cust.columns = [cust_col, 'Total Purchase']
                        st.dataframe(top_cust.style.format({'Total Purchase': '₹{:,.2f}'}), use_container_width=True)
                    except:
                        st.info("Could not load customer data")
                
                if date_col and date_col in df.columns:
                    try:
                        df_date = df.copy()
                        df_date[date_col] = pd.to_datetime(df_date[date_col], dayfirst=True)
                        df_date['Month'] = df_date[date_col].dt.month_name()
                        top_months = df_date.groupby('Month')[sales_col].sum().sort_values(ascending=False).head(5).reset_index()
                        st.markdown("### Top Months")
                        st.dataframe(top_months.style.format({sales_col: '₹{:,.2f}'}), use_container_width=True)
                    except:
                        pass
            else:
                st.info("Select a Sales column to view top performers")
        
        # ==================== TAB 3: VIVA - STATISTICS ====================
        with tab3:
            st.subheader("📈 Detailed Statistics")
            
            if sales_col and sales_col in df.columns:
                sales_data = pd.to_numeric(df[sales_col], errors='coerce').dropna()
                
                if len(sales_data) > 0:
                    col1, col2, col3, col4 = st.columns(4)
                    
                    with col1:
                        st.metric("Total Sales", f"₹{sales_data.sum():,.2f}")
                        st.metric("Mean (Average)", f"₹{sales_data.mean():,.2f}")
                    
                    with col2:
                        st.metric("Median", f"₹{sales_data.median():,.2f}")
                        mode_val = sales_data.mode()
                        st.metric("Mode", f"₹{mode_val.iloc[0]:,.2f}" if not mode_val.empty else "N/A")
                    
                    with col3:
                        st.metric("Std Deviation", f"₹{sales_data.std():,.2f}")
                        st.metric("Variance", f"₹{sales_data.var():,.2f}")
                    
                    with col4:
                        st.metric("Minimum", f"₹{sales_data.min():,.2f}")
                        st.metric("Maximum", f"₹{sales_data.max():,.2f}")
                    
                    st.subheader("Percentiles")
                    percentiles = [0, 10, 25, 50, 75, 90, 95, 99, 100]
                    perc_values = np.percentile(sales_data, percentiles)
                    perc_df = pd.DataFrame({
                        'Percentile': [f"{p}th" for p in percentiles],
                        'Value': [f"₹{v:,.2f}" for v in perc_values]
                    })
                    st.dataframe(perc_df, use_container_width=True)
                    
                    st.subheader("Summary Statistics")
                    st.dataframe(sales_data.describe(), use_container_width=True)
                else:
                    st.warning("No valid numeric data found")
            else:
                st.info("Select a Sales column to view statistics")
        
        # ==================== TAB 4: VIVA - FORECAST ====================
        with tab4:
            st.subheader("🔮 Sales Forecast")
            
            if date_col and sales_col and date_col in df.columns and sales_col in df.columns:
                with st.expander("Forecast Settings", expanded=True):
                    col1, col2, col3 = st.columns(3)
                    with col1:
                        days = st.slider("Forecast Days", 7, 90, 30)
                    with col2:
                        show_ci = st.checkbox("Show Confidence Interval", True)
                    with col3:
                        generate_btn = st.button("Generate Forecast", use_container_width=True)
                
                if generate_btn:
                    with st.spinner("Calculating forecast..."):
                        result, error = forecast_sales(df, date_col, sales_col, days)
                        
                        if error:
                            st.error(error)
                        else:
                            fig = go.Figure()
                            
                            # Historical data
                            fig.add_trace(go.Scatter(
                                x=result['historical_dates'],
                                y=result['historical_values'],
                                mode='lines+markers',
                                name='Historical',
                                line=dict(color='#667eea', width=3)
                            ))
                            
                            # Forecast
                            fig.add_trace(go.Scatter(
                                x=result['dates'],
                                y=result['predictions'],
                                mode='lines+markers',
                                name='Forecast',
                                line=dict(color='#ff6b6b', width=3, dash='dash')
                            ))
                            
                            # Confidence interval
                            if show_ci:
                                fig.add_trace(go.Scatter(
                                    x=result['dates'] + result['dates'][::-1],
                                    y=result['upper_bound'].tolist() + result['lower_bound'].tolist()[::-1],
                                    fill='toself',
                                    fillcolor='rgba(255,107,107,0.2)',
                                    line=dict(color='rgba(255,255,255,0)'),
                                    name='95% Confidence'
                                ))
                            
                            fig.update_layout(
                                title=f"{days}-Day Sales Forecast",
                                xaxis_title="Date",
                                yaxis_title=sales_col,
                                height=600,
                                hovermode='x unified'
                            )
                            
                            st.plotly_chart(fig, use_container_width=True)
                            
                            st.subheader("Forecast Summary")
                            col1, col2, col3, col4 = st.columns(4)
                            
                            with col1:
                                total_forecast = sum(result['predictions'])
                                st.metric("Total Forecast", f"₹{total_forecast:,.2f}")
                            
                            with col2:
                                avg_forecast = np.mean(result['predictions'])
                                st.metric("Daily Average", f"₹{avg_forecast:,.2f}")
                            
                            with col3:
                                peak_idx = np.argmax(result['predictions'])
                                peak_day = result['dates'][peak_idx].strftime('%d-%m-%Y')
                                st.metric("Peak Day", peak_day)
                            
                            with col4:
                                growth = ((result['predictions'][-1] - result['predictions'][0]) / result['predictions'][0]) * 100
                                st.metric("Growth", f"{growth:.1f}%")
                else:
                    st.info("Click 'Generate Forecast' to see chart")
            else:
                st.info("Select Date and Sales columns to enable forecasting")
        
        # ==================== TAB 5: VIVA - MAPS ====================
        with tab5:
            st.subheader("🗺️ Geographic Sales Map")
            
            loc_cols = [col for col in df.columns if any(x in col.lower() for x in ['city','region','state','country','location'])]
            
            if loc_cols and sales_col:
                loc_col = st.selectbox("Select Location Column", loc_cols)
                
                st.info("Map feature shows sales distribution by location. Sample coordinates for major Indian cities are pre-configured.")
                
                if st.button("Generate Map", use_container_width=True):
                    fig, error = create_sales_map(df, loc_col, sales_col)
                    if error:
                        st.error(f"Map error: {error}")
                    else:
                        st.plotly_chart(fig, use_container_width=True)
                        
                        with st.expander("View Location Data"):
                            loc_data = df.groupby(loc_col)[sales_col].agg(['sum', 'mean', 'count']).reset_index()
                            loc_data.columns = [loc_col, 'Total Sales', 'Average Sale', 'Transaction Count']
                            loc_data = loc_data.sort_values('Total Sales', ascending=False)
                            st.dataframe(loc_data.style.format({
                                'Total Sales': '₹{:,.2f}',
                                'Average Sale': '₹{:,.2f}'
                            }), use_container_width=True)
            else:
                st.info("Add location columns (City, Region, State) to your data to use maps")
        
        # ==================== TAB 6: VIVA - INSIGHTS ====================
        with tab6:
            st.subheader("💡 AI Business Insights")
            
            if sales_col and sales_col in df.columns:
                if st.button("Generate AI Insights", use_container_width=True):
                    with st.spinner("AI is analyzing your data..."):
                        insights = generate_insights(df, date_col, sales_col, category_col)
                        
                        st.markdown("### Key Findings")
                        for insight in insights:
                            st.info(insight)
                        
                        st.markdown("### Recommendations")
                        if any("outliers" in i.lower() for i in insights):
                            st.warning("Review outlier transactions for potential fraud or business opportunities")
                        if any("Top Category" in i for i in insights):
                            st.success("Focus marketing efforts on top performing categories")
                        if any("Low Performer" in i for i in insights):
                            st.warning("Consider reviewing underperforming categories for improvement or discontinuation")
                        
                        insights_text = "\n".join(insights)
                        st.download_button(
                            label="Download Insights",
                            data=insights_text,
                            file_name=f"insights_{datetime.now().strftime('%Y%m%d')}.txt",
                            mime="text/plain"
                        )
            else:
                st.info("Select a Sales column to generate AI insights")
        
                # ==================== TAB 7: EXPORT ====================
        with tab7:
            st.subheader("📥 Export Data")
            
            # Row 1: Basic Exports
            col1, col2, col3 = st.columns(3)
            
            with col1:
                csv = df.to_csv(index=False)
                st.download_button(
                    label="📥 Download CSV",
                    data=csv,
                    file_name=f"data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv",
                    mime="text/csv",
                    use_container_width=True
                )
                st.caption("CSV format")
            
            with col2:
                try:
                    output = BytesIO()
                    with pd.ExcelWriter(output, engine='openpyxl') as writer:
                        df.to_excel(writer, index=False, sheet_name='Sales Data')
                    st.download_button(
                        label="📥 Download Excel",
                        data=output.getvalue(),
                        file_name=f"data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.xlsx",
                        mime="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                        use_container_width=True
                    )
                    st.caption("Excel format")
                except:
                    st.error("Excel export failed")
            
            with col3:
                json_str = df.to_json(orient='records', date_format='iso')
                st.download_button(
                    label="📥 Download JSON",
                    data=json_str,
                    file_name=f"data_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json",
                    mime="application/json",
                    use_container_width=True
                )
                st.caption("JSON format")
            
            st.markdown("---")
            
            # Row 2: HTML Report
            st.markdown("### 📄 HTML Report")
            col1, col2 = st.columns(2)
            
            with col1:
                report_title = st.text_input("Report Title", "Sales Analysis Report")
                company_name = st.text_input("Company Name", "Your Company")
            
            if st.button("📄 Generate HTML Report", use_container_width=True):
                html = create_html_report(df, date_col, sales_col, category_col, report_title, company_name)
                st.download_button(
                    label="📥 Download HTML Report",
                    data=html,
                    file_name=f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
                    mime="text/html"
                )
            
            st.markdown("---")
            
            # Row 3: Summary Report
            if sales_col and sales_col in df.columns:
                sales_data = pd.to_numeric(df[sales_col], errors='coerce').dropna()
                
                summary = f"""
╔══════════════════════════════════════════════════════════════╗
║                 SALES ANALYSIS SUMMARY REPORT                 ║
╚══════════════════════════════════════════════════════════════╝

📊 DATASET OVERVIEW
────────────────────────────────────────────────────────────────
Total Records: {df.shape[0]:,}
Total Columns: {df.shape[1]}
Missing Values: {df.isna().sum().sum()}
Duplicate Rows: {df.duplicated().sum()}

💰 SALES METRICS
────────────────────────────────────────────────────────────────
Total Sales: ₹{sales_data.sum():,.2f}
Average Sale: ₹{sales_data.mean():,.2f}
Median Sale: ₹{sales_data.median():,.2f}
Best Sale: ₹{sales_data.max():,.2f}
Lowest Sale: ₹{sales_data.min():,.2f}
Total Transactions: {len(sales_data):,}

🏆 TOP PERFORMERS
────────────────────────────────────────────────────────────────
"""
                
                if category_col and category_col in df.columns:
                    try:
                        top_cat = df.groupby(category_col)[sales_col].sum().idxmax()
                        top_cat_value = df.groupby(category_col)[sales_col].sum().max()
                        summary += f"Best Category: {top_cat} (₹{top_cat_value:,.2f})\n"
                    except:
                        pass
                
                if date_col and date_col in df.columns:
                    try:
                        df_date = df.copy()
                        df_date[date_col] = pd.to_datetime(df_date[date_col], dayfirst=True)
                        df_date['Month'] = df_date[date_col].dt.month_name()
                        month_sales = df_date.groupby('Month')[sales_col].sum()
                        if not month_sales.empty:
                            best_month = month_sales.idxmax()
                            best_month_value = month_sales.max()
                            summary += f"Best Month: {best_month} (₹{best_month_value:,.2f})\n"
                    except:
                        pass
                
                summary += f"""
────────────────────────────────────────────────────────────────
Report Generated: {datetime.now().strftime('%d-%m-%Y %I:%M %p')}
"""
                
                st.text_area("Summary Preview", summary, height=300)
                st.download_button(
                    label="📥 Download Summary",
                    data=summary,
                    file_name=f"summary_{datetime.now().strftime('%Y%m%d_%H%M%S')}.txt",
                    use_container_width=True
                )
            
            st.markdown("---")
            
            # ==================== NEW: COMPLETE REPORT (ALL 7 CHARTS TOGETHER) ====================
            st.markdown("### ⭐ COMPLETE REPORT - All 7 Charts Together")
            st.caption("Download ONE HTML file containing ALL 7 charts in one place!")
            
            if st.button("📊 Generate Complete Report (All 7 Charts)", use_container_width=True):
                with st.spinner("Generating complete report with all 7 charts..."):
                    
                    sales_data_report = pd.to_numeric(df[sales_col], errors='coerce').dropna() if sales_col and sales_col in df.columns else pd.Series([0])
                    
                    charts_html = ""
                    
                    # 1. Line Chart
                    if date_col and date_col in df.columns:
                        try:
                            df_line = df.copy()
                            df_line[date_col] = pd.to_datetime(df_line[date_col], dayfirst=True)
                            df_line = df_line.sort_values(date_col)
                            fig_line = px.line(df_line, x=date_col, y=sales_col, title="Sales Trend Over Time")
                            fig_line.update_layout(height=400, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📈 1. Sales Trend (Line Chart)</h3>{fig_line.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📈 1. Sales Trend (Line Chart)</h3><p>Select Date column to view</p></div>"
                    
                    # 2. Bar Chart
                    if category_col and category_col in df.columns:
                        try:
                            bar_data = df.groupby(category_col)[sales_col].sum().reset_index().head(10)
                            fig_bar = px.bar(bar_data, x=category_col, y=sales_col, title="Top Categories by Sales", color=sales_col)
                            fig_bar.update_layout(height=400, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📊 2. Category Comparison (Bar Chart)</h3>{fig_bar.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📊 2. Category Comparison (Bar Chart)</h3><p>Select Category column to view</p></div>"
                    
                    # 3. Pie Chart
                    if category_col and category_col in df.columns:
                        try:
                            pie_data = df.groupby(category_col)[sales_col].sum().reset_index().head(6)
                            fig_pie = px.pie(pie_data, values=sales_col, names=category_col, title="Sales Distribution", hole=0.3)
                            fig_pie.update_layout(height=400, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🥧 3. Sales Distribution (Pie Chart)</h3>{fig_pie.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🥧 3. Sales Distribution (Pie Chart)</h3><p>Select Category column to view</p></div>"
                    
                    # 4. Box Plot
                    if len(sales_data_report) > 0:
                        try:
                            fig_box = px.box(y=sales_data_report, title="Sales Distribution Statistics")
                            fig_box.update_layout(height=400, yaxis_tickprefix="₹", template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📦 4. Statistical Distribution (Box Plot)</h3>{fig_box.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>📦 4. Statistical Distribution (Box Plot)</h3><p>Could not generate</p></div>"
                    
                    # 5. Heatmap
                    numeric_cols_heat = df.select_dtypes(include=[np.number]).columns.tolist()
                    if len(numeric_cols_heat) > 1:
                        try:
                            corr = df[numeric_cols_heat].corr()
                            fig_heat = px.imshow(corr, text_auto=True, aspect="auto", title="Correlation Heatmap", color_continuous_scale='RdBu_r')
                            fig_heat.update_layout(height=500, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔥 5. Correlation Analysis (Heatmap)</h3>{fig_heat.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔥 5. Correlation Analysis (Heatmap)</h3><p>Need 2+ numeric columns</p></div>"
                    
                    # 6. Scatter Plot
                    numeric_cols_scatter = df.select_dtypes(include=[np.number]).columns.tolist()
                    if len(numeric_cols_scatter) >= 2:
                        try:
                            x_col = numeric_cols_scatter[0]
                            y_col = numeric_cols_scatter[1] if len(numeric_cols_scatter) > 1 else numeric_cols_scatter[0]
                            fig_scatter = px.scatter(df, x=x_col, y=y_col, title=f"{y_col} vs {x_col}", trendline="ols")
                            fig_scatter.update_layout(height=400, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔵 6. Relationship Analysis (Scatter Plot)</h3>{fig_scatter.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔵 6. Relationship Analysis (Scatter Plot)</h3><p>Need 2+ numeric columns</p></div>"
                    
                    # 7. Funnel Chart
                    if category_col and category_col in df.columns:
                        try:
                            funnel_data = df.groupby(category_col)[sales_col].sum().reset_index().head(8)
                            fig_funnel = px.funnel(funnel_data, x=sales_col, y=category_col, title="Sales Funnel")
                            fig_funnel.update_layout(height=500, template="plotly_white")
                            charts_html += f"<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔻 7. Sales Funnel</h3>{fig_funnel.to_html(full_html=False, include_plotlyjs='cdn')}</div>"
                        except:
                            charts_html += "<div style='background:#f8f9fa; margin:20px 0; padding:20px; border-radius:15px;'><h3 style='color:#667eea;'>🔻 7. Sales Funnel</h3><p>Select Category column to view</p></div>"
                    
                    complete_html = f"""
                    <!DOCTYPE html>
                    <html>
                    <head>
                        <title>Complete Sales Analysis Report</title>
                        <meta charset="UTF-8">
                        <script src="https://cdn.plot.ly/plotly-latest.min.js"></script>
                        <style>
                            body {{ font-family: 'Segoe UI', Arial, sans-serif; margin: 20px; background: #f5f5f5; }}
                            .container {{ max-width: 1400px; margin: 0 auto; background: white; padding: 30px; border-radius: 20px; }}
                            h1 {{ color: #667eea; text-align: center; }}
                            .stats-grid {{ display: grid; grid-template-columns: repeat(4, 1fr); gap: 20px; margin: 30px 0; }}
                            .stat-card {{ background: linear-gradient(135deg, #667eea, #764ba2); color: white; padding: 20px; border-radius: 15px; text-align: center; }}
                            .stat-value {{ font-size: 28px; font-weight: bold; }}
                            .footer {{ text-align: center; margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #999; }}
                            @media print {{ .stat-card {{ break-inside: avoid; }} }}
                        </style>
                    </head>
                    <body>
                        <div class="container">
                            <h1>📊 COMPLETE SALES ANALYSIS REPORT</h1>
                            <p style="text-align: center;">Generated: {datetime.now().strftime('%d %B %Y at %I:%M %p')}</p>
                            <p style="text-align: center;">Records: {df.shape[0]:,} | Columns: {df.shape[1]}</p>
                            
                            <div class="stats-grid">
                                <div class="stat-card"><div class="stat-value">₹{sales_data_report.sum():,.2f}</div><div>Total Sales</div></div>
                                <div class="stat-card"><div class="stat-value">₹{sales_data_report.mean():,.2f}</div><div>Average</div></div>
                                <div class="stat-card"><div class="stat-value">₹{sales_data_report.median():,.2f}</div><div>Median</div></div>
                                <div class="stat-card"><div class="stat-value">{len(sales_data_report):,}</div><div>Transactions</div></div>
                            </div>
                            
                            {charts_html}
                            
                            <div class="footer">
                                <p>Generated by Auto Sales Analyzer Pro | Final Year Project</p>
                                <p>This report includes all 7 chart types</p>
                            </div>
                        </div>
                    </body>
                    </html>
                    """
                    
                    st.download_button(
                        label="📥 Download Complete Report (All 7 Charts)",
                        data=complete_html,
                        file_name=f"complete_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html",
                        mime="text/html",
                        use_container_width=True
                    )
                    st.success("✅ Complete report generated! Open in browser to view all 7 charts.")
        
        # ==================== VIVA: NAVIGATION BUTTONS ====================
        st.markdown("---")
        col1, col2, col3 = st.columns([1,1,1])
        with col1:
            if st.button("← Upload New File"):
                st.session_state.step = 2
                st.session_state.df = None
                st.session_state.cleaned_df = None
                st.rerun()
        with col2:
            if st.button("← Back to Welcome"):
                st.session_state.step = 1
                st.session_state.df = None
                st.session_state.cleaned_df = None
                st.rerun()

    # ==================== VIVA: FOOTER ====================
    st.markdown("---")
    st.markdown("""
    <div class="footer">
        Automated Sales Data Analysis System | Final Year Project v5.0 | 7 Powerful Charts | Complete Report | PDF Export
    </div>
    """, unsafe_allow_html=True)

# ==================== VIVA: MAIN ENTRY POINT ====================
if not st.session_state.logged_in:
    show_login_page()
else:
    main_app()

try:
    if 'df' in locals() or 'df' in globals():
        st.session_state.cleaned_df = df
except:
    pass