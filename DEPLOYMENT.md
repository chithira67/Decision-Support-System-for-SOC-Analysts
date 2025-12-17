# Deployment Guide

## Local Development

```bash
# Activate environment
venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Start both services
python run.py
```

API: http://localhost:8000
Streamlit: http://localhost:8501
API Docs: http://localhost:8000/docs

## Configuration

Create `.env` from `.env.example`:
```bash
API_KEY=your_api_key
OPENAI_API_KEY=your_key
LOG_LEVEL=INFO
```

## Docker

```bash
docker build -t incident-response .
docker run -p 8000:8000 -p 8501:8501 incident-response
```

## Production

Use Gunicorn for API:
```bash
pip install gunicorn
gunicorn api.main:app --workers 4 --worker-class uvicorn.workers.UvicornWorker
```

## Troubleshooting

**Port in use:**
```bash
# Windows
netstat -ano | findstr :8000
taskkill /PID <PID> /F

# macOS/Linux
lsof -ti:8000 | xargs kill -9
```

**Module errors:**
```bash
pip install -r requirements.txt --upgrade
```

**API not responding:**
- Check: `curl http://localhost:8000/health`
- Check firewall on port 8000
- Check API logs in terminal
