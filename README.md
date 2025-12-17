# AI Cybersecurity Incident Response Assistant

A multi-agent system for automated threat detection and incident response.

## Features

- Multi-agent architecture (log monitoring, threat analysis, intelligence retrieval, response generation)
- FAISS-based semantic search for threat intelligence
- REST API with FastAPI
- Streamlit dashboard
- Input sanitization and validation
- Real-time threat classification

## Installation

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## Usage

Start both API and Streamlit:
```bash
python run.py
```

Or run separately:
```bash
# Terminal 1
python -m uvicorn api.main:app --host 0.0.0.0 --port 8000

# Terminal 2
streamlit run ui/app.py
```

Then open `http://localhost:8501`

## API Endpoints

- `GET /health` - Health check
- `GET /analyze` - Analyze sample logs
- `POST /analyze-custom` - Analyze custom logs
- `GET /threats/database` - Get threat database
- `POST /threat-search` - Search threats

API docs available at `http://localhost:8000/docs`

## Project Structure

```
agents/              - Log monitor, threat analysis, response generation
api/                 - FastAPI server
ui/                  - Streamlit dashboard
ir/                  - Threat intelligence and FAISS vector store
security/            - Authentication and input validation
nlp/                 - Entity extraction and classification
data/                - Sample logs
```

## Threat Detection

Detects 8 threat types:
- Brute Force (T1110)
- Network Service Scanning (T1046)
- Valid Accounts (T1078)
- Exploit Public-Facing Application (T1190)
- Phishing (T1566)
- Masquerading (T1036)
- Application Layer Protocol (T1071)
- Data Encrypted for Impact (T1486)

## Configuration

Create `.env` file from `.env.example`:
```bash
cp .env.example .env
```

Edit with your settings:
```
API_KEY=your_api_key
OPENAI_API_KEY=your_openai_key
LOG_LEVEL=INFO
```

## Tech Stack

- Python 3.8+
- FastAPI
- Streamlit
- FAISS
- LangChain
- spaCy
- scikit-learn

## License

MIT
