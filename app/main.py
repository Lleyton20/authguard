from fastapi import FastAPI

from .db import engine
from .models import Base
from .routes import auth

Base.metadata.create_all(bind=engine)

app = FastAPI(title="AuthGuard", description="A small authentication service built to demonstrate secure auth patterns.")

app.include_router(auth.router)


@app.get("/health")
def health():
    return {"status": "ok"}
