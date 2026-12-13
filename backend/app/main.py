from contextlib import asynccontextmanager

from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware

from app.ai.engine import get_threat_engine
from app.api import adaptive_builder, ai, auth, autonomous_security, dashboard, defence, network, reports, simulations
from app.core.config import get_settings
from app.database.init_db import init_database
from app.security_engine.continuous_monitor import continuous_monitor
from app.security_engine.realtime_telemetry import realtime_telemetry
from app.simulator.ws_manager import ws_manager

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    init_database(seed_demo=settings.SEED_DEMO_DATA)
    get_threat_engine()
    continuous_monitor.start()
    yield
    realtime_telemetry.stop()
    await continuous_monitor.stop()


app = FastAPI(
    title="CYBER TWIN API",
    description="AI-Driven Digital Twin Framework for Controlled Cyberattack Simulation, Risk Estimation, and Defence Validation.",
    version="1.0.0",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth.router)
app.include_router(dashboard.router)
app.include_router(network.router)
app.include_router(simulations.router)
app.include_router(ai.router)
app.include_router(defence.router)
app.include_router(reports.router)
app.include_router(autonomous_security.router)
app.include_router(adaptive_builder.router)


@app.get("/api/health")
def health_check():
    return {"status": "ok", "service": settings.APP_NAME, "environment": settings.APP_ENV}


@app.websocket("/ws/telemetry")
async def websocket_telemetry(websocket: WebSocket):
    await ws_manager.connect(websocket)
    try:
        while True:
            await websocket.receive_text()
    except WebSocketDisconnect:
        await ws_manager.disconnect(websocket)
    except Exception:
        await ws_manager.disconnect(websocket)
