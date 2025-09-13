# Password Security Analyzer 🔐

A comprehensive web-based password analysis tool that evaluates password strength, checks for data breaches, and generates secure passwords. Built with Python Flask and featuring real-time analysis with Socket.IO integration.

## Features ✨

### Password Analysis
- **Strength Assessment**: Comprehensive password strength scoring (0-100)
- **Security Level Classification**: Very Weak, Weak, Medium, Strong, Very Strong
- **Entropy Calculation**: Measures password randomness and unpredictability
- **Crack Time Estimation**: Estimates time required to crack the password
- **Vulnerability Detection**: Identifies common password weaknesses

### Data Breach Checking
- **Have I Been Pwned Integration**: Checks passwords against known data breaches
- **Secure API Calls**: Uses k-anonymity model to protect password privacy
- **Real-time Breach Status**: Immediate feedback on password compromise status

### Password Generation
- **Customizable Length**: Generate passwords from 8-64 characters
- **Character Set Options**: Include/exclude special characters
- **Automatic Analysis**: Generated passwords are automatically analyzed
- **One-click Copy**: Easy clipboard copying for generated passwords

### Analytics & Visualization
- **Real-time Statistics**: Track analysis metrics and trends
- **Distribution Charts**: Visual representation of password strength distribution
- **Session Statistics**: Monitor analysis history and performance
- **Live Updates**: Socket.IO powered real-time updates

## Project Structure 📁

```
password_analyzer/
│
├── password_analyzer.py      # Main Flask application
├── templates/
│   └── dashboard.html         # Web interface template
└── README.md                  # Project documentation
```

## Technology Stack 🛠️

- **Backend**: Python Flask
- **Frontend**: HTML5, CSS3, JavaScript
- **Real-time Communication**: Socket.IO
- **Charts**: Chart.js
- **Security**: Have I Been Pwned API
- **Styling**: Custom CSS with gradient backgrounds and glassmorphism effects

## Installation & Setup 🚀

### Prerequisites
- Python 3.7 or higher
- pip (Python package installer)

### Installation Steps

1. **Clone the repository**:
   ```bash
   git clone https://github.com/vicky-vn/password_analyzer.git
   cd password_analyzer
   ```

2. **Install required packages**:
   ```bash
   pip install flask flask-socketio requests hashlib secrets string
   ```

3. **Run the application**:
   ```bash
   python password_analyzer.py
   ```

4. **Open your browser**:
   Navigate to `http://localhost:5000` to access the application

## Usage Guide 📖

### Analyzing a Password
1. Enter your password in the "Analyze Password" section
2. Click "Analyze Security" button
3. Review the comprehensive analysis results including:
   - Security level and strength score
   - Breach check status
   - Vulnerability assessment
   - Entropy and crack time estimates

### Generating Secure Passwords
1. Set desired password length (8-64 characters)
2. Choose whether to include special characters
3. Click "Generate Secure Password"
4. Click on the generated password to copy to clipboard

### Viewing Analytics
- Monitor real-time statistics in the dashboard
- View password strength distribution charts
- Track analysis history and trends

## API Endpoints 🔌

- `POST /api/analyze` - Analyze password strength and security
- `POST /api/generate` - Generate secure passwords
- `GET /api/stats` - Retrieve analysis statistics

## Security Features 🔒

- **Privacy Protection**: Passwords are never stored or logged
- **Secure API Integration**: Uses k-anonymity for breach checking
- **Client-side Security**: Password analysis happens securely
- **No Data Persistence**: All analysis is temporary and session-based

## Features in Detail 🔍

### Password Strength Algorithm
The analyzer evaluates passwords based on:
- Length and character diversity
- Common pattern detection
- Dictionary word identification
- Sequential character detection
- Keyboard pattern recognition
- Entropy calculation

### Breach Detection
- Integrates with Have I Been Pwned API
- Uses SHA-1 hash prefix matching
- Maintains user privacy through k-anonymity
- Provides detailed breach information

### Real-time Updates
- Socket.IO integration for live statistics
- Automatic chart updates
- Real-time analysis notifications
- Session-based analytics tracking

## Browser Compatibility 🌐

- Chrome/Chromium (recommended)
- Firefox
- Safari
- Edge
- Mobile browsers (responsive design)

## Contributing 🤝

Contributions are welcome! Please feel free to:
- Report bugs
- Suggest new features
- Submit pull requests
- Improve documentation

## License 📄

This project is open source and available under the [MIT License](LICENSE).

## Acknowledgments 🙏

- **Have I Been Pwned** for breach data API
- **Chart.js** for visualization components
- **Socket.IO** for real-time communication
- **Flask** community for the excellent framework

## Support 💬

If you encounter any issues or have questions:
- Open an issue on GitHub
- Check the documentation
- Review the code for implementation details

---

**Built with ❤️ by [vicky-vn](https://github.com/vicky-vn)**
