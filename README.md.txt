# 📊 Auto Sales Analyzer Pro

An intelligent web-based sales data analysis system that automates data cleaning, generates 7 interactive charts, predicts future sales using AI, and provides actionable business insights.

## 🚀 Features

- ✅ **Auto Data Cleaning** - Removes duplicates, fills missing values
- ✅ **7 Interactive Charts** - Line, Bar, Pie, Box Plot, Heatmap, Scatter, Funnel
- ✅ **AI Sales Forecasting** - Predicts future sales using Polynomial Regression
- ✅ **Geographic Maps** - Visualize sales by location
- ✅ **AI Business Insights** - Automatic recommendations and outlier detection
- ✅ **One-Click Complete Report** - Download all 7 charts together
- ✅ **Secure Authentication** - Login/Register with SHA-256 password hashing
- ✅ **Account Lockout** - 5 failed attempts = 15 minutes lock
- ✅ **Dark/Light Mode** - Theme toggle
- ✅ **Multiple Exports** - CSV, Excel, JSON, HTML, PDF

## 🛠️ Technologies

- Python 3.10+
- Streamlit - Web Framework
- Pandas, NumPy - Data Processing
- Plotly - Interactive Charts
- Scikit-learn - ML Forecasting
- SQLite3 - Database
- SHA-256 - Password Security

## 📋 Installation

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/sales-analyzer-pro.git
cd sales-analyzer-pro

# 2. Install dependencies
pip install -r requirements.txt

# 3. Run the app
streamlit run app.py

🎯 How to Use
Register/Login - Create an account

Upload File - Upload CSV or Excel sales data

Select Columns - Choose Date, Sales, and Category columns

Explore - View 7 charts, forecast, maps, and insights

Export - Download reports

📊 Sample Data Format
date	product	category	price	quantity	sales	customer	city
01-01-2024	Laptop	Electronics	50000	2	100000	Rahul	Mumbai
🔒 Security Features
SHA-256 password hashing with salt

Account lockout after 5 failed attempts

Password strength validation

Login history tracking

📈 Test Results
Total Test Cases: 26

Passed: 26

Pass Rate: 100%

👨‍💻 Author
ABHISHEK CD