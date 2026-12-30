# Video & Audio Transcoder API

A cloud service that converts uploaded video into audio and text transcripts.

## Screenshots

The signed-in screen is shown with sample files; it was captured without the AWS back end.

**Home: uploads, files and jobs**

![Home: uploads, files and jobs](docs/screenshots/home.png)

**Sign in**

![Sign in](docs/screenshots/transcoder-login.png)

## Features

- Upload video and queue processing jobs
- Convert to audio with FFmpeg and transcribe with Vosk
- Sign in through AWS Cognito, with email verification codes
- Job list and downloads for audio and transcripts

## Built with

Python, FastAPI, FFmpeg, Vosk, SQLite, AWS (Cognito, S3, ECS, SQS, IAM, CloudWatch)

## Run it

The app needs an AWS Cognito user pool. Set your pool, client ID and client secret in `app/config.py` before starting. It will not start without a reachable pool.

```bash
docker build -t transcoder .
docker run --rm -p 8000:8000 transcoder
```

Open http://localhost:8000. API docs are at `/docs`.
