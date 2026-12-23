import secrets
from sqlalchemy import text
from sqlalchemy.exc import IntegrityError
from fastapi import (
    FastAPI,
    Depends,
    HTTPException,
    Request,
    BackgroundTasks
)
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy.orm import Session
from sqlalchemy import func
from .database import (
    engine,
    Base,
    get_db,
    set_org_context
)
from slowapi import _rate_limit_exceeded_handler
from slowapi.errors import RateLimitExceeded
from .limiter import limiter

from . import models
from . import analyze
from . import audit
from .rag.retrieve import search as search_knowledge
from .schemas import (
    RegisterIn,
    LoginIn,
    ApiKeyCreate,
    EventIn,
    InviteIn
)
from .security import (
    hash_password,
    verify_password,
    create_token,
    new_api_key
)
from .deps import current_user, require_admin, api_key_org
from .detector import detect
from .rules import check_bruteforce, check_sqli
from .incidents import attach_detection
from . import notify
from .routes_incidents import router as incidents_router
from .routes_automation import router as automation_router
from .routes_knowledge import router as knowledge_router

# Create new tables if they do not already exist.
# Existing database tables and records are preserved.
Base.metadata.create_all(bind=engine)



app = FastAPI(
    title="SentinelAI API",
    description="AI-powered intrusion detection backend",
    version="1.0.0"
)
app.include_router(incidents_router) #adding incidend endpoint in my application
app.include_router(automation_router)
app.include_router(knowledge_router)
app.state.limiter = limiter
app.add_exception_handler(
    RateLimitExceeded,
    _rate_limit_exceeded_handler
)


# Allow the React development server to communicate with FastAPI.
app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://localhost:5173",
        "http://127.0.0.1:5173"
    ],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"]
)


# --------------------------------------------------
# Health
# --------------------------------------------------

@app.get("/health")
def health():
    return {"status": "healthy"}


# --------------------------------------------------
# Authentication
# --------------------------------------------------


@app.post("/auth/register")
@limiter.limit("5/minute")
def register(
    request: Request,
    data: RegisterIn,
    db: Session = Depends(get_db)
):
    # Generate credentials in Python.
    org_api_key = secrets.token_urlsafe(32)
    raw_api_key, key_hash = new_api_key()
    password_hash = hash_password(data.password)

    # Perform registration through the protected PostgreSQL function.
    result = db.execute(
        text("""
            SELECT
                result_status,
                user_id,
                org_id,
                org_name
            FROM app_private.register_organization_user(
                :org_name,
                :org_api_key,
                :email,
                :password_hash,
                :api_key_hash
            )
        """),
        {
            "org_name": data.org_name,
            "org_api_key": org_api_key,
            "email": data.email,
            "password_hash": password_hash,
            "api_key_hash": key_hash
        }
    ).mappings().one()

    # Handle registration errors.
    if result["result_status"] == "email_exists":
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="Email is already registered."
        )

    if result["result_status"] == "organization_has_user":
        db.rollback()
        raise HTTPException(
            status_code=400,
            detail="Organization already has a registered user."
        )

    if result["result_status"] != "success":
        db.rollback()
        raise HTTPException(
            status_code=500,
            detail="Registration failed."
        )

    # Commit the successful registration.
    db.commit()

    user_id = result["user_id"]
    org_id = result["org_id"]
    org_name = result["org_name"]

    # Set the signed organization context.
    set_org_context(db, org_id)

    # Create a JWT for the newly registered administrator.
    token = create_token(
        user_id=user_id,
        org_id=org_id,
        role="admin"
    )

    return {
        "message": "Registration successful",
        "user_id": user_id,
        "email": data.email,
        "org_id": org_id,
        "org_name": org_name,
        "access_token": token,
        "token_type": "bearer",
        "api_key": raw_api_key
    }

@app.post("/auth/login")
@limiter.limit("10/minute")
def login(
    request: Request,
    data: LoginIn,
    db: Session = Depends(get_db)
):
    result = db.execute(
        text("""
            SELECT
                user_id,
                org_id,
                user_role,
                password_hash
            FROM app_private.lookup_user_for_login(:email)
        """),
        {"email": data.email}
    )

    user = result.mappings().first()

    if not user or not verify_password(
        data.password,
        user["password_hash"]
    ):
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password"
        )

    # Establish the signed organization context.
    set_org_context(db, user["org_id"])

    # Record successful login.
    audit.log(
        db=db,
        org_id=user["org_id"],
        user_id=user["user_id"],
        action="login_success",
        resource="user",
        detail={"role": user["user_role"]},
        ip=request.client.host if request.client else None
    )

    db.commit()

    access_token = create_token(
        user_id=user["user_id"],
        org_id=user["org_id"],
        role=user["user_role"]
    )

    return {
        "access_token": access_token,
        "token_type": "bearer"
    }
@app.get("/auth/me")
def get_current_user(user=Depends(current_user)):
    return {
        "id": user.id,
        "email": user.email,
        "role": user.role,
        "org_id": user.org_id
    }


# --------------------------------------------------
# Organization
# --------------------------------------------------

@app.get("/organizations")
def get_organizations(
    user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    organizations = db.query(models.Organization).filter(
        models.Organization.id == user.org_id
    ).all()

    return [
        {
            "id": org.id,
            "name": org.name,
            "created_at": org.created_at
        }
        for org in organizations
    ]

# --------------------------------------------------
# User management
# --------------------------------------------------


@app.post("/users/invite")
def invite_user(
    request: Request,
    body: InviteIn,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    email = str(body.email).strip().lower()

    # Check whether the email already exists in this organization.
    existing_user = db.query(models.User).filter_by(
        email=email
    ).first()

    if existing_user:
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    user = models.User(
        email=email,
        password_hash=hash_password(body.password),
        role=body.role,
        org_id=admin.org_id
    )

    db.add(user)

    try:
        # Insert the user first so its ID is available for the audit log.
        db.flush()

        audit.log(
            db=db,
            org_id=admin.org_id,
            user_id=admin.id,
            action="user_invited",
            resource="user",
            detail={
                "invited_user_id": user.id,
                "email": user.email,
                "role": user.role
            },
            ip=request.client.host if request.client else None
        )

        # Commit the invitation and audit record together.
        db.commit()
        db.refresh(user)

    except IntegrityError:
        db.rollback()

        # Also handles an email registered in another organization.
        # The global unique constraint prevents duplicate accounts.
        raise HTTPException(
            status_code=409,
            detail="Email already registered"
        )

    return {
        "id": user.id,
        "email": user.email,
        "role": user.role
    }



@app.get("/users")
def list_users(
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    rows = db.query(models.User).filter_by(
        org_id=admin.org_id
    ).order_by(models.User.id).all()

    return [
        {
            "id": user.id,
            "email": user.email,
            "role": user.role
        }
        for user in rows
    ]

# --------------------------------------------------
# API key management
# --------------------------------------------------


@app.post("/api-keys")
def create_api_key(
    request: Request,
    data: ApiKeyCreate,
    user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    raw_api_key, key_hash = new_api_key()

    api_key = models.ApiKey(
        org_id=user.org_id,
        name=data.name,
        key_hash=key_hash,
        active=True
    )

    db.add(api_key)

    # Flush to obtain the new API key ID without committing yet.
    db.flush()

    # Record API key creation in the audit log.
    audit.log(
        db=db,
        org_id=user.org_id,
        user_id=user.id,
        action="api_key_created",
        resource="api_key",
        detail={
            "api_key_id": api_key.id,
            "name": api_key.name
        },
        ip=request.client.host if request.client else None
    )

    # Commit the API key and audit record together.
    db.commit()
    db.refresh(api_key)

    # The raw key is returned only once.
    return {
        "id": api_key.id,
        "name": api_key.name,
        "api_key": raw_api_key,
        "message": "Store this API key securely. It cannot be retrieved later."
    }


# --------------------------------------------------
# Security events and detection
# --------------------------------------------------


@app.post("/events")
def create_event(
    event: EventIn,
    background_tasks: BackgroundTasks,
    organization=Depends(api_key_org),
    db: Session = Depends(get_db)
):
    # Store the incoming event using the existing database columns.
    new_event = models.SecurityEvent(
        org_id=organization.id,
        source_ip=event.source_ip,
        dest_ip=None,
        event_type=event.event_type,
        request_path=event.request_path,
        username=None,
        success=event.success,
        features=event.features
    )

    db.add(new_event)
    db.commit()
    db.refresh(new_event)

    detections = []
    alert_incident_ids = []

    # Rule 1: Brute-force detection.
    if event.event_type == "auth":
        brute_force_result = check_bruteforce(
            organization.id,
            event.source_ip,
            event.success
        )

        if brute_force_result:
            label, confidence, severity = brute_force_result

            detections.append({
                "model_name": "RuleBased",
                "predicted_label": label,
                "confidence": confidence,
                "severity": severity,
                "explanation": (
                    "Five or more failed login attempts "
                    "from the same IP within five minutes."
                )
            })

    # Rule 2: SQL injection detection.
    if event.event_type == "web_request":
        sqli_result = check_sqli(event.request_path or "")

        if sqli_result:
            label, confidence, severity = sqli_result

            detections.append({
                "model_name": "RuleBased",
                "predicted_label": label,
                "confidence": confidence,
                "severity": severity,
                "explanation": (
                    "A suspicious SQL injection pattern "
                    "was detected in the request path."
                )
            })

    # Rule 3: Machine-learning detection.
    if event.features:
        try:
            ml_result = detect(event.features)

            # Store only non-benign predictions.
            if ml_result["predicted_label"] != "BENIGN":
                detections.append(ml_result)

        except Exception as error:
            raise HTTPException(
                status_code=400,
                detail=f"Model detection failed: {str(error)}"
            )

    # Save detections and attach them to incidents.
    for result in detections:
        detection = models.DetectionResult(
            event_id=new_event.id,
            model_name=result["model_name"],
            predicted_label=result["predicted_label"],
            confidence=result["confidence"],
            severity=result["severity"],
            explanation=result["explanation"]
        )

        db.add(detection)

        # Assign an ID before linking the detection.
        db.flush()

        # Find or create the associated incident.
        incident, alert = attach_detection(
            db,
            detection,
            new_event
        )

        # Collect incident IDs that need notifications.
        if alert:
            alert_incident_ids.append(incident.id)
    # Commit all detection and incident changes first.
    db.commit()

    # Schedule notifications only after the database commit.
    for incident_id in alert_incident_ids:
        background_tasks.add_task(
            notify.notify_incident_alert,
            incident_id,
            organization.id
        )

    return {
        "event_id": new_event.id,
        "org_id": organization.id,
        "detections": detections
    }



# --------------------------------------------------
# Dashboard endpoints
# --------------------------------------------------

@app.get("/events")
def get_events(
    user=Depends(current_user),
    db: Session = Depends(get_db)
):
    events = db.query(models.SecurityEvent).filter(
        models.SecurityEvent.org_id == user.org_id
    ).order_by(
        models.SecurityEvent.id.desc()
    ).all()

    return events


@app.get("/detections")
def get_detections(
    user=Depends(current_user),
    db: Session = Depends(get_db)
):
    detections = (
        db.query(models.DetectionResult)
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id
        )
        .filter(
            models.SecurityEvent.org_id == user.org_id
        )
        .order_by(
            models.DetectionResult.id.desc()
        )
        .all()
    )

    return detections


@app.get("/stats")
def get_stats(
    user=Depends(current_user),
    db: Session = Depends(get_db)
):
    total_events = db.query(
        func.count(models.SecurityEvent.id)
    ).filter(
        models.SecurityEvent.org_id == user.org_id
    ).scalar()

    total_detections = (
        db.query(func.count(models.DetectionResult.id))
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id
        )
        .filter(
            models.SecurityEvent.org_id == user.org_id
        )
        .scalar()
    )

    detection_counts = (
        db.query(
            models.DetectionResult.predicted_label,
            func.count(models.DetectionResult.id)
        )
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id
        )
        .filter(
            models.SecurityEvent.org_id == user.org_id
        )
        .group_by(
            models.DetectionResult.predicted_label
        )
        .all()
    )

    return {
        "total_events": total_events or 0,
        "total_detections": total_detections or 0,
        "detections_by_type": {
            label: count
            for label, count in detection_counts
        }
    }


# --------------------------------------------------
# AI Analysis and Knowledge Search (Phase 2)
# --------------------------------------------------

@app.post("/detections/{det_id}/analyze")
@limiter.limit("10/minute")
def analyze_detection(
    request: Request,
    det_id: int,
    user=Depends(current_user),
    db: Session = Depends(get_db)
):
    # Find the detection only if its event belongs to this organization.
    detection = (
        db.query(models.DetectionResult)
        .join(
            models.SecurityEvent,
            models.DetectionResult.event_id == models.SecurityEvent.id
        )
        .filter(
            models.DetectionResult.id == det_id,
            models.SecurityEvent.org_id == user.org_id
        )
        .first()
    )

    if not detection:
        raise HTTPException(
            status_code=404,
            detail="Detection not found."
        )

    try:
        return analyze.run_analysis(db, detection)

    except analyze.AnalysisError as error:
        raise HTTPException(
            status_code=503,
            detail=str(error)
        )


@app.get("/detections/{det_id}/analysis")
def get_detection_analysis(
    det_id: int,
    user=Depends(current_user),
    db: Session = Depends(get_db)
):
    # Retrieve the analysis only from the current organization.
    result = (
        db.query(models.Analysis)
        .filter(
            models.Analysis.detection_id == det_id,
            models.Analysis.org_id == user.org_id
        )
        .order_by(models.Analysis.created_at.desc())
        .first()
    )

    if not result:
        raise HTTPException(
            status_code=404,
            detail="Analysis not found."
        )

    return {
        "id": result.id,
        "detection_id": result.detection_id,
        "analysis": result.result,
        "sources": result.sources,
        "grounded": result.grounded,
        "model": result.model,
        "created_at": result.created_at
    }


@app.get("/knowledge/search")
def search_knowledge_base(
    q: str,
    k: int = 5,
    user=Depends(current_user)
):
    # Prevent excessively long search queries.
    q = q.strip()

    if not q:
        raise HTTPException(
            status_code=400,
            detail="Search query cannot be empty."
        )

    if len(q) > 300:
        raise HTTPException(
            status_code=400,
            detail="Search query cannot exceed 300 characters."
        )

    # Restrict the number of retrieved results.
    k = max(1, min(k, 10))

    try:
        results = search_knowledge(q, k=k)

        return {
            "query": q,
            "count": len(results),
            "results": results
        }

    except Exception as error:
        raise HTTPException(
            status_code=503,
            detail="Knowledge base search is unavailable. Check Qdrant."
        )


@app.get("/audit-logs")
def get_audit_logs(
    limit: int = 100,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    # Restrict the requested number of records.
    limit = max(1, min(limit, 500))

    # RLS provides an additional database-level organization boundary.
    logs = (
        db.query(models.AuditLog)
        .filter(models.AuditLog.org_id == admin.org_id)
        .order_by(models.AuditLog.created_at.desc())
        .limit(limit)
        .all()
    )

    return [
        {
            "id": log.id,
            "org_id": log.org_id,
            "user_id": log.user_id,
            "action": log.action,
            "resource": log.resource,
            "detail": log.detail,
            "ip_address": log.ip_address,
            "created_at": log.created_at
        }
        for log in logs
    ]
