# Railway Deployment Guide

## FastAPI Backend Deployment

Deploy your FastAPI backend to Railway.app for free.

### Step 1: Push to GitHub

```bash
git add Procfile runtime.txt
git commit -m "Add Railway deployment config"
git push origin main
```

### Step 2: Create Railway Account

1. Go to [railway.app](https://railway.app)
2. Sign up with GitHub
3. Authorize Railway to access your repositories

### Step 3: Deploy Your Project

1. Click **"New Project"**
2. Select **"Deploy from GitHub repo"**
3. Find your `Decision-Support-System-for-SOC-Analysts` repo
4. Click **"Deploy"**

Railway will automatically:
- Detect it's a Python project
- Install dependencies from `requirements.txt`
- Run the command from `Procfile`
- Assign a public URL (e.g., `https://incident-response-prod.railway.app`)

### Step 4: Get Your API URL

Once deployed:
1. Go to your Railway project dashboard
2. Click the **"Deployments"** tab
3. Find your deployment URL (looks like: `https://your-project.railway.app`)
4. Copy the full URL

### Step 5: Connect Streamlit to Your API

#### Option A: Using Streamlit Cloud Secrets (Recommended)

1. Deploy Streamlit to Streamlit Cloud
2. In your Streamlit app settings, go to **"Secrets"**
3. Add:
   ```
   API_URL = "https://your-railway-url.railway.app"
   ```
4. The app will automatically use this URL

#### Option B: Manual Configuration

Update the API URL input in the Streamlit sidebar to your Railway URL.

### Step 6: Test It

1. Open your Streamlit Cloud app
2. Enter your Railway URL in the API URL field
3. Click **"Start Analysis"** to test the connection

---

## Environment Variables

Railway automatically sets:
- `PORT` - the port your app runs on (automatically 8000)
- Other system variables as needed

Your `Procfile` uses `$PORT` to listen on the correct port.

---

## Troubleshooting

**API returns 502 Bad Gateway**
- Check Railway deployment logs (click "View Logs")
- Verify `api.main:app` exists in your code
- Ensure all dependencies are in `requirements.txt`

**Cannot connect to API from Streamlit**
- Verify the URL in Streamlit matches your Railway URL
- Check CORS is enabled in `api/main.py` (it should be)
- Verify API key is correct

**Deployment fails**
- Check Railway build logs for errors
- Ensure `Procfile` and `runtime.txt` are in repo root
- Verify all dependencies are in `requirements.txt`

---

## Free Tier Limits

Railway free tier includes:
- 5 GB storage
- $5 credit/month (usually enough for hobby projects)
- Outbound bandwidth included

Perfect for CV projects and demos!

---

## After Deployment

Your complete stack is now:
- ✅ **Streamlit Cloud** - Frontend (https://share.streamlit.io)
- ✅ **Railway** - Backend API (https://your-project.railway.app)
- ✅ **GitHub** - Source code

All hosted, no local server needed!
