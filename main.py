from fastapi import FastAPI, Depends, HTTPException, Query, UploadFile, File, Form, Request
from fastapi.staticfiles import StaticFiles
from fastapi.responses import FileResponse, Response
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from sqlalchemy import text, create_engine, Column, Integer, String, Enum, DateTime, ForeignKey, Text, func, extract, UniqueConstraint, CheckConstraint
from sqlalchemy.ext.declarative import declarative_base
from sqlalchemy.orm import sessionmaker, Session, relationship
from sqlalchemy.dialects.postgresql import insert as pg_insert
from pydantic import BaseModel
import enum, datetime, uuid, os, shutil, warnings, secrets, hmac, hashlib, smtplib
import json
import re
import urllib.request
import urllib.error
from urllib.parse import quote
from email.message import EmailMessage
from io import BytesIO
from PIL import Image, ImageOps
from dotenv import load_dotenv
from passlib.context import CryptContext
from typing import Optional, List
import jwt
from jwt.exceptions import InvalidTokenError
from datetime import timedelta, timezone
from decimal import Decimal, InvalidOperation
from cryptography.fernet import Fernet, InvalidToken

from community_attachment_security import (
    validate_community_attachment,
    AttachmentValidationError,
)

# ============================================================
# 1. قاعدة البيانات
# ============================================================
load_dotenv(dotenv_path=os.path.join(os.path.dirname(os.path.abspath(__file__)), ".env"))
DATABASE_URL = os.getenv("DATABASE_URL")
if not DATABASE_URL:
    raise RuntimeError("DATABASE_URL is missing from environment")
engine = create_engine(DATABASE_URL)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)
Base = declarative_base()
pwd_context = CryptContext(schemes=["pbkdf2_sha256"], deprecated="auto")


def has_pdf_markers(content: bytes) -> bool:
    if not content.startswith(b"%PDF-"):
        return False

    return b"%%EOF" in content[-1024:]


# ============================================================
# 2. JWT والمصادقة
# ============================================================
SECRET_KEY = os.getenv("SECRET_KEY")
if not SECRET_KEY:
    raise RuntimeError("SECRET_KEY is missing from environment")
ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 30

def create_access_token(data: dict, expires_delta: Optional[timedelta] = None):
    to_encode = data.copy()
    expire = datetime.datetime.now(timezone.utc) + (expires_delta or timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES))
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)



def get_smtp_encryption():
    key = os.getenv("SMTP_ENCRYPTION_KEY")
    if not key:
        raise RuntimeError("مفتاح تشفير إعدادات البريد غير مهيأ.")

    try:
        return Fernet(key.encode())
    except Exception:
        raise RuntimeError("مفتاح تشفير إعدادات البريد غير صالح.")


def get_smtp_settings(db):
    keys = [
        "smtp_host",
        "smtp_port",
        "smtp_username",
        "smtp_password_encrypted",
        "smtp_sender",
        "smtp_use_tls",
    ]

    stored = {
        item.key: item.value
        for item in db.query(PlatformSettings).filter(
            PlatformSettings.key.in_(keys)
        ).all()
    }

    # إذا بدأت إعدادات DB، يجب أن تكون مكتملة ولا نخلطها مع .env.
    if stored:
        required = [
            "smtp_host",
            "smtp_port",
            "smtp_username",
            "smtp_password_encrypted",
            "smtp_sender",
            "smtp_use_tls",
        ]
        if any(not stored.get(key) for key in required):
            raise RuntimeError("إعدادات SMTP المحفوظة غير مكتملة.")

        try:
            password = get_smtp_encryption().decrypt(
                stored["smtp_password_encrypted"].encode()
            ).decode()
        except (InvalidToken, UnicodeDecodeError):
            raise RuntimeError("تعذر فك تشفير كلمة مرور SMTP.")

        settings = {
            "host": stored["smtp_host"],
            "port": stored["smtp_port"],
            "username": stored["smtp_username"],
            "password": password,
            "sender": stored["smtp_sender"],
            "use_tls": stored["smtp_use_tls"].strip().lower(),
        }
    else:
        settings = {
            "host": os.getenv("SMTP_HOST"),
            "port": os.getenv("SMTP_PORT", "587"),
            "username": os.getenv("SMTP_USER"),
            "password": os.getenv("SMTP_PASSWORD"),
            "sender": os.getenv("SMTP_FROM"),
            "use_tls": os.getenv("SMTP_USE_TLS", "true").strip().lower(),
        }

    if not all((
        settings["host"],
        settings["username"],
        settings["password"],
        settings["sender"],
    )):
        raise RuntimeError("خدمة البريد الإلكتروني غير مهيأة.")

    try:
        settings["port"] = int(settings["port"])
    except (TypeError, ValueError):
        raise RuntimeError("منفذ SMTP غير صالح.")

    if not 1 <= settings["port"] <= 65535:
        raise RuntimeError("منفذ SMTP خارج النطاق المسموح.")

    if settings["use_tls"] not in ("true", "1", "yes"):
        raise RuntimeError("يجب تفعيل TLS لخدمة البريد.")

    return settings


def send_password_reset_email(recipient: str, otp: str, db=None):
    if db is None:
        raise RuntimeError("جلسة قاعدة البيانات مطلوبة لإرسال البريد.")

    settings = get_smtp_settings(db)

    message = EmailMessage()
    message["Subject"] = "رمز استعادة كلمة المرور - LegalNet"
    message["From"] = settings["sender"]
    message["To"] = recipient
    message.set_content(
        f"رمز استعادة كلمة المرور الخاص بك هو: {otp}\n"
        "صلاحية الرمز 10 دقائق. لا تشارك هذا الرمز مع أي شخص."
    )

    import ssl

    with smtplib.SMTP(
        settings["host"],
        settings["port"],
        timeout=15
    ) as server:
        server.ehlo()
        server.starttls(context=ssl.create_default_context())
        server.ehlo()
        server.login(settings["username"], settings["password"])
        server.send_message(message)


security = HTTPBearer()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

# ============================================================
# 3. الأنواع (Enums)
# ============================================================
class UserRole(str, enum.Enum):
    ADMIN = "admin"
    LAWYER = "lawyer"
    TRAINEE = "trainee"
    CLIENT = "client"

class ConsultationStatus(str, enum.Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    REJECTED = "rejected"
    COMPLETED = "completed"

class TrainingStatus(str, enum.Enum):
    PENDING = "pending"
    ACTIVE = "active"
    COMPLETED = "completed"
    REJECTED = "rejected"

class ComplaintStatus(str, enum.Enum):
    PENDING = "pending"
    RESOLVED = "resolved"
    REJECTED = "rejected"

class DocumentType(str, enum.Enum):
    UNIVERSITY_CERT = "university_cert"
    BAR_CARD = "bar_card"
    ID_CARD = "id_card"
    OTHER = "other"

# ============================================================
# 4. نماذج SQLAlchemy (جميع العلاقات)
# ============================================================
class User(Base):
    __tablename__ = "users"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    email = Column(String, unique=True, index=True)
    hashed_password = Column(String)
    full_name = Column(String)
    role = Column(Enum(UserRole))
    is_verified = Column(Integer, default=0)
    is_active = Column(Integer, default=0)
    token_version = Column(Integer, nullable=False, default=0, server_default=text("0"))
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    lawyer_profile = relationship("Lawyer", back_populates="user", uselist=False)
    trainee_profile = relationship("Trainee", back_populates="user", uselist=False)
    client_profile = relationship("Client", back_populates="user", uselist=False)
    complaints = relationship("Complaint", back_populates="user")
    documents = relationship("UserDocument", back_populates="user")


class AgreementVersion(Base):
    __tablename__ = "agreement_versions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    version = Column(String, nullable=False, unique=True, index=True)
    status = Column(String, nullable=False, default="draft", index=True)
    content_sha256 = Column(String, nullable=True)
    created_by = Column(String, ForeignKey("users.id"), nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )
    approved_by = Column(String, ForeignKey("users.id"), nullable=True)
    approved_at = Column(DateTime(timezone=True), nullable=True)
    disabled_by = Column(String, ForeignKey("users.id"), nullable=True)
    disabled_at = Column(DateTime(timezone=True), nullable=True)


class UserAgreementAcceptance(Base):
    __tablename__ = "user_agreement_acceptances"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    agreement_version = Column(String, nullable=False)
    accepted_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )

    __table_args__ = (
        UniqueConstraint(
            "user_id",
            "agreement_version",
            name="uq_user_agreement_acceptance"
        ),
    )


class Lawyer(Base):
    __tablename__ = "lawyers"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), unique=True)
    bio = Column(Text, nullable=True)
    city = Column(String)
    country = Column(String)
    phone = Column(String, nullable=True)
    years_experience = Column(Integer, default=0)
    specialties = Column(Text, nullable=True)
    working_hours = Column(String, nullable=True)
    profile_image = Column(String, nullable=True)
    ratings = relationship("LawyerRating", back_populates="lawyer")
    user = relationship("User", back_populates="lawyer_profile")
    consultations = relationship("Consultation", back_populates="lawyer")
    trainees = relationship("Trainee", back_populates="supervisor")

class Trainee(Base):
    __tablename__ = "trainees"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), unique=True)
    supervisor_id = Column(String, ForeignKey("lawyers.id"), nullable=True)
    training_status = Column(Enum(TrainingStatus), default=TrainingStatus.PENDING)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)
    evaluation = Column(Integer, nullable=True)
    city = Column(String, nullable=True)
    phone = Column(String, nullable=True)
    country = Column(String, nullable=True)
    university = Column(String, nullable=True)
    study_specialty = Column(String, nullable=True)
    education_status = Column(String, nullable=True)
    profile_image = Column(String, nullable=True)
    user = relationship("User", back_populates="trainee_profile")
    supervisor = relationship("Lawyer", back_populates="trainees")

class Client(Base):
    __tablename__ = "clients"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), unique=True)
    phone = Column(String, nullable=True)
    address = Column(String, nullable=True)
    city = Column(String, nullable=True)
    country = Column(String, nullable=True)
    profile_image = Column(String, nullable=True)
    user = relationship("User", back_populates="client_profile")
    consultations = relationship("Consultation", back_populates="client")

class Consultation(Base):
    __tablename__ = "consultations"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    client_id = Column(String, ForeignKey("clients.id"))
    lawyer_id = Column(String, ForeignKey("lawyers.id"))
    status = Column(Enum(ConsultationStatus), default=ConsultationStatus.PENDING)
    subject = Column(String)
    description = Column(Text, nullable=True)
    room_name = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc), onupdate=lambda: datetime.datetime.now(timezone.utc))
    client = relationship("Client", back_populates="consultations")
    lawyer = relationship("Lawyer", back_populates="consultations")
    messages = relationship("Message", back_populates="consultation")
    files = relationship("ConsultationFile", back_populates="consultation")


class ConsultationOffer(Base):
    __tablename__ = "consultation_offers"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))

    consultation_id = Column(
        String, ForeignKey("consultations.id"), nullable=False, index=True
    )
    lawyer_id = Column(
        String, ForeignKey("lawyers.id"), nullable=False
    )
    client_id = Column(
        String, ForeignKey("clients.id"), nullable=False
    )

    amount_minor = Column(Integer, nullable=False)
    currency_code = Column(String, nullable=False, default="USDT")

    status = Column(String, nullable=False, default="pending")

    created_at = Column(
        DateTime, default=lambda: datetime.datetime.now(timezone.utc)
    )
    responded_at = Column(DateTime, nullable=True)
    expires_at = Column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint("amount_minor > 0"),
        CheckConstraint("currency_code = 'USDT'"),
        CheckConstraint(
            "status IN ('pending', 'accepted', 'rejected', 'superseded', 'expired')"
        ),
    )

class ConsultationPayment(Base):
    __tablename__ = "consultation_payments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))

    offer_id = Column(
        String, ForeignKey("consultation_offers.id"),
        nullable=False, unique=True
    )
    consultation_id = Column(
        String, ForeignKey("consultations.id"), nullable=False
    )
    client_id = Column(String, ForeignKey("clients.id"), nullable=False)
    lawyer_id = Column(String, ForeignKey("lawyers.id"), nullable=False)

    gross_amount_minor = Column(Integer, nullable=False)
    fee_rate_bps = Column(Integer, nullable=False)
    platform_fee_minor = Column(Integer, nullable=False)
    lawyer_net_minor = Column(Integer, nullable=False)

    currency_code = Column(String, nullable=False, default="USDT")
    status = Column(String, nullable=False, default="awaiting_payment")

    network_code = Column(String, nullable=True)
    chain_id = Column(String, nullable=True)
    tx_hash = Column(String, nullable=True)
    confirmations = Column(Integer, nullable=False, default=0)

    created_at = Column(
        DateTime, default=lambda: datetime.datetime.now(timezone.utc)
    )
    paid_at = Column(DateTime, nullable=True)

    __table_args__ = (
        CheckConstraint("gross_amount_minor > 0"),
        CheckConstraint("fee_rate_bps >= 0 AND fee_rate_bps <= 10000"),
        CheckConstraint("platform_fee_minor >= 0"),
        CheckConstraint("lawyer_net_minor >= 0"),
        CheckConstraint(
            "gross_amount_minor = platform_fee_minor + lawyer_net_minor"
        ),
        CheckConstraint("currency_code = 'USDT'"),
        CheckConstraint("confirmations >= 0"),
        CheckConstraint(
            "status IN ('awaiting_payment', 'confirming', 'paid', "
            "'failed', 'expired', 'refunded')"
        ),
        UniqueConstraint(
            "network_code", "tx_hash",
            name="uq_consultation_payment_network_tx"
        ),
    )


class UserWalletAddress(Base):
    __tablename__ = "user_wallet_addresses"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    network_code = Column(String, nullable=False)
    chain_id = Column(String, nullable=False)
    address = Column(String, nullable=False)
    account_index = Column(Integer, nullable=True)
    derivation_path = Column(String, nullable=True)
    verified_at = Column(DateTime, nullable=False)
    created_at = Column(
        DateTime,
        default=lambda: datetime.datetime.now(timezone.utc),
        nullable=False
    )
    is_active = Column(Integer, nullable=False, default=1)

    __table_args__ = (
        UniqueConstraint(
            "user_id", "network_code", "address",
            name="uq_user_wallet_network_address"
        ),
        CheckConstraint(
            "network_code IN ('BSC', 'TRON')"
        ),
        CheckConstraint("is_active IN (0, 1)"),
    )


class WalletLinkChallenge(Base):
    __tablename__ = "wallet_link_challenges"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    network_code = Column(String, nullable=False)
    chain_id = Column(String, nullable=False)
    address = Column(String, nullable=False)
    account_index = Column(Integer, nullable=True)
    nonce = Column(String, nullable=False, unique=True)
    message = Column(Text, nullable=True)
    expires_at = Column(DateTime, nullable=False)
    used_at = Column(DateTime, nullable=True)
    created_at = Column(
        DateTime,
        default=lambda: datetime.datetime.now(timezone.utc),
        nullable=False
    )

    __table_args__ = (
        CheckConstraint("network_code IN ('BSC', 'TRON')"),
    )


class Message(Base):
    __tablename__ = "messages"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    consultation_id = Column(String, ForeignKey("consultations.id"))
    sender_id = Column(String, ForeignKey("users.id"))
    content = Column(Text)
    is_read = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    consultation = relationship("Consultation", back_populates="messages")
    sender = relationship("User", foreign_keys=[sender_id])

class ConsultationFile(Base):
    __tablename__ = "consultation_files"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    consultation_id = Column(String, ForeignKey("consultations.id"))
    file_name = Column(String)
    file_path = Column(String)
    uploaded_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    consultation = relationship("Consultation", back_populates="files")

class Specialty(Base):
    __tablename__ = "specialties"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    name = Column(String, unique=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))

class Complaint(Base):
    __tablename__ = "complaints"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"))
    subject = Column(String)
    message = Column(Text)
    status = Column(Enum(ComplaintStatus), default=ComplaintStatus.PENDING)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    user = relationship("User", back_populates="complaints")

class Notification(Base):
    __tablename__ = "notifications"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    title = Column(String)
    content = Column(Text)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))


class SiteVisitor(Base):
    __tablename__ = "site_visitors"
    visitor_hash = Column(String, primary_key=True)
    first_seen = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.datetime.now(timezone.utc))


class SiteVisit(Base):
    __tablename__ = "site_visits"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    visitor_hash = Column(String, nullable=False, index=True)
    visit_key = Column(String, nullable=False, unique=True, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False, default=lambda: datetime.datetime.now(timezone.utc))

class UserDocument(Base):
    __tablename__ = "user_documents"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"))
    doc_type = Column(Enum(DocumentType))
    file_name = Column(String)
    file_path = Column(String)
    uploaded_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    is_approved = Column(Integer, default=0)
    rejection_reason = Column(Text, nullable=True)
    user = relationship("User", back_populates="documents")

class ActivityLog(Base):
    __tablename__ = "activity_logs"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"))
    action = Column(String)
    details = Column(Text)
    ip = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))

class UserNotification(Base):
    __tablename__ = "user_notifications"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"))
    title = Column(String)
    content = Column(Text)
    is_read = Column(Integer, default=0)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    notification_type = Column(String(50), nullable=True)
    target_type = Column(String(50), nullable=True)
    target_id = Column(String(100), nullable=True)
    dedupe_key = Column(String(255), nullable=True)

class LawyerRating(Base):
    __tablename__ = "lawyer_ratings"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    lawyer_id = Column(String, ForeignKey("lawyers.id"))
    client_id = Column(String, ForeignKey("clients.id"))
    rating = Column(Integer)
    comment = Column(Text, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    lawyer = relationship("Lawyer", back_populates="ratings")

class MeetingRoom(Base):
    __tablename__ = "meeting_rooms"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    lawyer_id = Column(String, ForeignKey("users.id"), unique=True)
    room_name = Column(String, unique=True)
    room_url = Column(String)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    is_active = Column(Integer, default=1)

class RoomInvitation(Base):
    __tablename__ = "room_invitations"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    room_id = Column(String, ForeignKey("meeting_rooms.id"))
    invited_user_id = Column(String, ForeignKey("users.id"))
    invited_by = Column(String, ForeignKey("users.id"))
    role = Column(String)
    status = Column(String, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))

class Appointment(Base):
    __tablename__ = "appointments"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    lawyer_id = Column(String, ForeignKey("users.id"))
    title = Column(String)
    description = Column(Text, nullable=True)
    start_time = Column(DateTime)
    end_time = Column(DateTime)
    invitee_id = Column(String, ForeignKey("users.id"), nullable=True)
    status = Column(String, default="scheduled")
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc), onupdate=lambda: datetime.datetime.now(timezone.utc))

class PasswordResetToken(Base):
    __tablename__ = "password_reset_tokens"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    token_hash = Column(String, nullable=False)
    expires_at = Column(DateTime(timezone=True), nullable=False)
    attempts = Column(Integer, default=0, nullable=False)
    used = Column(Integer, default=0, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(timezone.utc),
        nullable=False
    )


class PasswordResetRequestLimit(Base):
    __tablename__ = "password_reset_request_limits"

    email_hash = Column(String(64), primary_key=True)
    window_started_at = Column(DateTime(timezone=True), nullable=False)
    last_sent_at = Column(DateTime(timezone=True), nullable=False)
    send_count = Column(Integer, default=0, nullable=False)


class PasswordResetIPLimit(Base):
    __tablename__ = "password_reset_ip_limits"

    ip_hash = Column(String(64), primary_key=True)
    window_started_at = Column(DateTime(timezone=True), nullable=False)
    request_count = Column(Integer, default=0, nullable=False)


class PasswordResetGrant(Base):
    __tablename__ = "password_reset_grants"

    token_hash = Column(String(64), primary_key=True)
    user_id = Column(
        String,
        ForeignKey("users.id"),
        nullable=False,
        index=True
    )
    expires_at = Column(DateTime(timezone=True), nullable=False)
    used = Column(Integer, default=0, nullable=False)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(timezone.utc),
        nullable=False
    )



class WalletIntegrationGrant(Base):
    __tablename__ = "wallet_integration_grants"

    token_hash = Column(String(64), primary_key=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    purpose = Column(String, nullable=False, default="wallet_link")
    expires_at = Column(DateTime(timezone=True), nullable=False, index=True)
    used_at = Column(DateTime(timezone=True), nullable=True)
    created_at = Column(
        DateTime(timezone=True),
        default=lambda: datetime.datetime.now(timezone.utc),
        nullable=False
    )

    __table_args__ = (
        CheckConstraint("purpose = 'wallet_link'"),
    )




# ============================================================
# نظام المهام التدريبية
# ============================================================

class TrainingTask(Base):
    __tablename__ = "training_tasks"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    lawyer_id = Column(String, ForeignKey("lawyers.id"), nullable=False, index=True)
    title = Column(String(200), nullable=False)
    description = Column(Text, nullable=False)
    due_at = Column(DateTime, nullable=True)
    status = Column(String(20), nullable=False, default="active")
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime, nullable=False, default=lambda: datetime.datetime.now(timezone.utc), onupdate=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        CheckConstraint("status IN ('active', 'archived')", name="ck_training_tasks_status"),
    )


class TrainingAssignment(Base):
    __tablename__ = "training_assignments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    task_id = Column(String, ForeignKey("training_tasks.id"), nullable=False, index=True)
    trainee_id = Column(String, ForeignKey("trainees.id"), nullable=False, index=True)
    status = Column(String(30), nullable=False, default="assigned")
    assigned_at = Column(DateTime, nullable=False, default=lambda: datetime.datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint("task_id", "trainee_id", name="uq_training_assignment_task_trainee"),
        CheckConstraint(
            "status IN ('assigned', 'in_progress', 'submitted', 'revision_requested', 'accepted')",
            name="ck_training_assignments_status"
        ),
    )


class TrainingSubmission(Base):
    __tablename__ = "training_submissions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    assignment_id = Column(String, ForeignKey("training_assignments.id"), nullable=False, index=True)
    content = Column(Text, nullable=True)
    file_name = Column(String, nullable=True)
    file_path = Column(String, nullable=True)
    version = Column(Integer, nullable=False, default=1)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("assignment_id", "version", name="uq_training_submission_version"),
        CheckConstraint("version >= 1", name="ck_training_submission_version"),
    )


class TrainingReview(Base):
    __tablename__ = "training_reviews"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    submission_id = Column(String, ForeignKey("training_submissions.id"), nullable=False, index=True)
    reviewer_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    decision = Column(String(30), nullable=False)
    feedback = Column(Text, nullable=True)
    rating = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        CheckConstraint(
            "decision IN ('accepted', 'revision_requested')",
            name="ck_training_reviews_decision"
        ),
        CheckConstraint(
            "rating IS NULL OR (rating >= 1 AND rating <= 5)",
            name="ck_training_reviews_rating"
        ),
    )




class LegalConversation(Base):
    __tablename__ = "legal_conversations"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_type = Column(String(20), nullable=False, index=True)
    trainee_id = Column(String, ForeignKey("trainees.id"), nullable=True, index=True)
    lawyer_id = Column(String, ForeignKey("lawyers.id"), nullable=True, index=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=True, index=True)
    friend_user_id = Column(
        String, ForeignKey("users.id"), nullable=True, index=True
    )
    status = Column(String(20), nullable=False, default="open", index=True)
    created_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )
    updated_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc),
        onupdate=lambda: datetime.datetime.now(timezone.utc)
    )


class LegalConversationMessage(Base):
    __tablename__ = "legal_conversation_messages"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    conversation_id = Column(
        String, ForeignKey("legal_conversations.id"),
        nullable=False, index=True
    )
    sender_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    content = Column(Text, nullable=False)
    created_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )



class LegalMessageAttachment(Base):
    __tablename__ = "legal_message_attachments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    legal_message_id = Column(
        String, ForeignKey("legal_conversation_messages.id"),
        nullable=True, index=True
    )
    consultation_message_id = Column(
        String, ForeignKey("messages.id"),
        nullable=True, index=True
    )
    uploader_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    object_key = Column(String, nullable=False, unique=True)
    original_filename = Column(String(255), nullable=False)
    content_type = Column(String(120), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    created_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )
    __table_args__ = (
        CheckConstraint(
            "(legal_message_id IS NOT NULL AND consultation_message_id IS NULL) "
            "OR (legal_message_id IS NULL AND consultation_message_id IS NOT NULL)",
            name="ck_legal_attachment_one_message"
        ),
    )


class AccountDeletionRequest(Base):
    __tablename__ = "account_deletion_requests"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, nullable=False, index=True)
    user_email = Column(String, nullable=False)
    user_role = Column(String, nullable=False)
    reason = Column(Text, nullable=True)
    status = Column(String(30), nullable=False, default="pending")
    was_active = Column(Integer, nullable=False, default=1)
    reviewed_by = Column(String, nullable=True)
    review_note = Column(Text, nullable=True)
    requested_at = Column(
        DateTime(timezone=True),
        nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )
    reviewed_at = Column(DateTime(timezone=True), nullable=True)

    cancelled_by = Column(String, nullable=True)
    cancellation_note = Column(Text, nullable=True)
    cancelled_at = Column(DateTime(timezone=True), nullable=True)



class ProfileChangeRequest(Base):
    __tablename__ = "profile_change_requests"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    changes = Column(Text, nullable=False)
    reason = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="pending", index=True)
    review_note = Column(Text, nullable=True)
    reviewed_by = Column(String, ForeignKey("users.id"), nullable=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc))
    reviewed_at = Column(DateTime(timezone=True), nullable=True)




# ============================================================
# LegalNet Community & Lawyer Friendships
# ============================================================

class LawyerFriendship(Base):
    __tablename__ = "lawyer_friendships"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    requester_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    addressee_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    status = Column(String, nullable=False, default="pending", index=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("requester_id", "addressee_id",
                         name="uq_lawyer_friendship_pair"),
        CheckConstraint("requester_id <> addressee_id",
                        name="ck_lawyer_friendship_not_self"),
        CheckConstraint("status IN ('pending', 'accepted', 'rejected', 'cancelled')",
                        name="ck_lawyer_friendship_status"),
    )

    deletion_status = Column(
        String(20), nullable=False, default="none", index=True
    )
    deletion_attempts = Column(Integer, nullable=False, default=0)
    deletion_last_error = Column(Text, nullable=True)
    deletion_started_at = Column(DateTime(timezone=True), nullable=True)


class CommunityPost(Base):
    __tablename__ = "community_posts"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    author_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    title = Column(String(250), nullable=False)
    body = Column(Text, nullable=False)
    category = Column(String(80), nullable=False, index=True)
    legal_question = Column(Text, nullable=True)
    tags = Column(Text, nullable=True)
    status = Column(String(20), nullable=False, default="published", index=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))


class CommunityPostView(Base):
    __tablename__ = "community_post_views"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    post_id = Column(
        String, ForeignKey("community_posts.id"),
        nullable=False, index=True
    )
    user_id = Column(
        String, ForeignKey("users.id"),
        nullable=False, index=True
    )
    created_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )

    __table_args__ = (
        UniqueConstraint("post_id", "user_id", name="uq_community_post_view_user"),
    )


class CommunityPostAttachment(Base):
    __tablename__ = "community_post_attachments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    post_id = Column(
        String, ForeignKey("community_posts.id"),
        nullable=False, index=True
    )
    uploader_id = Column(
        String, ForeignKey("users.id"),
        nullable=False, index=True
    )
    object_key = Column(String, nullable=False, unique=True)
    original_filename = Column(String(255), nullable=False)
    content_type = Column(String(120), nullable=False)
    size_bytes = Column(Integer, nullable=False)
    storage_status = Column(
        String(20),
        nullable=False,
        default="uploading",
        server_default="uploading"
    )
    created_at = Column(
        DateTime(timezone=True), nullable=False,
        default=lambda: datetime.datetime.now(timezone.utc)
    )
    __table_args__ = (
        CheckConstraint(
            "size_bytes > 0 AND size_bytes <= 15728640",
            name="ck_community_attachment_size"
        ),
        CheckConstraint(
            "storage_status IN ('uploading', 'ready')",
            name="ck_community_attachment_storage_status"
        ),
    )


class CommunityComment(Base):
    __tablename__ = "community_comments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    post_id = Column(String, ForeignKey("community_posts.id"), nullable=False, index=True)
    author_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    parent_id = Column(String, ForeignKey("community_comments.id"), nullable=True, index=True)
    body = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="published", index=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))
    updated_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))


class CommunityReaction(Base):
    __tablename__ = "community_reactions"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    post_id = Column(String, ForeignKey("community_posts.id"), nullable=False, index=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    reaction_type = Column(String(30), nullable=False, default="like")
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("post_id", "user_id", name="uq_community_reaction_user_post"),
    )


class CommunityBookmark(Base):
    __tablename__ = "community_bookmarks"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    post_id = Column(String, ForeignKey("community_posts.id"), nullable=False, index=True)
    user_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("post_id", "user_id", name="uq_community_bookmark_user_post"),
    )


class CommunityReport(Base):
    __tablename__ = "community_reports"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    reporter_id = Column(String, ForeignKey("users.id"), nullable=False, index=True)
    target_type = Column(String(20), nullable=False)
    target_id = Column(String, nullable=False, index=True)
    reason = Column(Text, nullable=False)
    status = Column(String(20), nullable=False, default="pending", index=True)
    created_at = Column(DateTime(timezone=True), nullable=False,
                        default=lambda: datetime.datetime.now(timezone.utc))
    reviewed_by = Column(String, ForeignKey("users.id"), nullable=True)
    reviewed_at = Column(DateTime(timezone=True), nullable=True)
    resolution = Column(Text, nullable=True)

    __table_args__ = (
        UniqueConstraint("reporter_id", "target_type", "target_id",
                         name="uq_community_report_per_user_target"),
        CheckConstraint("target_type IN ('post', 'comment')",
                        name="ck_community_report_target_type"),
    )


# PostgreSQL advisory lock: serialize all schema initialization.
_DATABASE_INIT_LOCK_CONNECTION = engine.connect()
_DATABASE_INIT_LOCK_CONNECTION.execute(
    text("SELECT pg_advisory_lock(20261226, 1)")
)

Base.metadata.create_all(bind=engine)

# Legal friendship deletion lifecycle.
with engine.begin() as conn:
    conn.exec_driver_sql("""
        ALTER TABLE lawyer_friendships
        ADD COLUMN IF NOT EXISTS deletion_status VARCHAR(20)
        NOT NULL DEFAULT 'none'
    """)
    conn.exec_driver_sql("""
        ALTER TABLE lawyer_friendships
        ADD COLUMN IF NOT EXISTS deletion_attempts INTEGER
        NOT NULL DEFAULT 0
    """)
    conn.exec_driver_sql("""
        ALTER TABLE lawyer_friendships
        ADD COLUMN IF NOT EXISTS deletion_last_error TEXT
    """)
    conn.exec_driver_sql("""
        ALTER TABLE lawyer_friendships
        ADD COLUMN IF NOT EXISTS deletion_started_at TIMESTAMPTZ
    """)
    conn.exec_driver_sql("""
        CREATE INDEX IF NOT EXISTS ix_lawyer_friendships_deletion_status
        ON lawyer_friendships (deletion_status)
    """)

# Legal friendship conversations: second participant and unique pair.
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE legal_conversations "
        "ADD COLUMN IF NOT EXISTS friend_user_id VARCHAR REFERENCES users(id)"
    )
    conn.exec_driver_sql("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_legal_friendship_conversation_pair
        ON legal_conversations (user_id, friend_user_id)
        WHERE conversation_type = 'friendship'
          AND user_id IS NOT NULL
          AND friend_user_id IS NOT NULL
    """)

# LEGALNET_COMMUNITY_ENGAGEMENT_V1
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE user_notifications "
        "ADD COLUMN IF NOT EXISTS notification_type VARCHAR(50)"
    )
    conn.exec_driver_sql(
        "ALTER TABLE user_notifications "
        "ADD COLUMN IF NOT EXISTS target_type VARCHAR(50)"
    )
    conn.exec_driver_sql(
        "ALTER TABLE user_notifications "
        "ADD COLUMN IF NOT EXISTS target_id VARCHAR(100)"
    )
    conn.exec_driver_sql(
        "ALTER TABLE user_notifications "
        "ADD COLUMN IF NOT EXISTS dedupe_key VARCHAR(255)"
    )
    conn.exec_driver_sql("""
        CREATE UNIQUE INDEX IF NOT EXISTS
        uq_user_notifications_dedupe_key
        ON user_notifications (dedupe_key)
        WHERE dedupe_key IS NOT NULL
    """)


# Community report review fields migration
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE community_reports "
        "ADD COLUMN IF NOT EXISTS reviewed_by VARCHAR REFERENCES users(id)"
    )
    conn.exec_driver_sql(
        "ALTER TABLE community_reports "
        "ADD COLUMN IF NOT EXISTS reviewed_at TIMESTAMP WITH TIME ZONE"
    )
    conn.exec_driver_sql(
        "ALTER TABLE community_reports "
        "ADD COLUMN IF NOT EXISTS resolution TEXT"
    )

# Community attachment storage status migration
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE community_post_attachments "
        "ADD COLUMN IF NOT EXISTS storage_status "
        "VARCHAR(20) NOT NULL DEFAULT 'ready'"
    )
    conn.exec_driver_sql(
        "ALTER TABLE community_post_attachments "
        "ALTER COLUMN storage_status SET DEFAULT 'uploading'"
    )
    conn.exec_driver_sql("""
        DO $$
        BEGIN
            IF NOT EXISTS (
                SELECT 1
                FROM pg_constraint
                WHERE conname = 'ck_community_attachment_storage_status'
                  AND conrelid = 'community_post_attachments'::regclass
            ) THEN
                ALTER TABLE community_post_attachments
                ADD CONSTRAINT ck_community_attachment_storage_status
                CHECK (storage_status IN ('uploading', 'ready'));
            END IF;
        END
        $$;
    """)

# Profile fields migration
with engine.begin() as conn:
    for table, column, definition in [
        ("lawyers", "phone", "VARCHAR"),
        ("clients", "city", "VARCHAR"),
        ("clients", "country", "VARCHAR"),
        ("trainees", "phone", "VARCHAR"),
        ("trainees", "country", "VARCHAR"),
        ("trainees", "university", "VARCHAR"),
        ("trainees", "study_specialty", "VARCHAR"),
        ("trainees", "education_status", "VARCHAR"),
    ]:
        conn.exec_driver_sql(
            f'ALTER TABLE "{table}" ADD COLUMN IF NOT EXISTS "{column}" {definition}'
        )




# إضافة صور الملفات الشخصية للموكل والمتدرب دون المساس بالسجلات.
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE clients ADD COLUMN IF NOT EXISTS profile_image VARCHAR"
    )
    conn.exec_driver_sql(
        "ALTER TABLE trainees ADD COLUMN IF NOT EXISTS profile_image VARCHAR"
    )

# إصدار الجلسات: ترحيل آمن مع الحفاظ على الجلسات الحالية.
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE users ADD COLUMN IF NOT EXISTS "
        "token_version INTEGER NOT NULL DEFAULT 0"
    )

# إضافة أعمدة سجل إلغاء الموافقة بشكل آمن
with engine.begin() as conn:
    conn.exec_driver_sql(
        "ALTER TABLE account_deletion_requests "
        "ADD COLUMN IF NOT EXISTS cancelled_by VARCHAR"
    )
    conn.exec_driver_sql(
        "ALTER TABLE account_deletion_requests "
        "ADD COLUMN IF NOT EXISTS cancellation_note TEXT"
    )
    conn.exec_driver_sql(
        "ALTER TABLE account_deletion_requests "
        "ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMP WITH TIME ZONE"
    )

# إضافة عمود الرسالة للجداول المنشأة مسبقاً دون المساس بالسجلات.
from sqlalchemy import inspect as sqlalchemy_inspect
from pathlib import Path

challenge_columns = {
    column["name"]
    for column in sqlalchemy_inspect(engine).get_columns("wallet_link_challenges")
}

if "message" not in challenge_columns:
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "ALTER TABLE wallet_link_challenges ADD COLUMN message TEXT"
        )

if "account_index" not in challenge_columns:
    with engine.begin() as connection:
        connection.exec_driver_sql(
            "ALTER TABLE wallet_link_challenges ADD COLUMN account_index INTEGER"
        )



# ============================================================
# 5. دوال المصادقة (بعد النماذج)
# ============================================================


def _password_reset_hash(purpose: str, value: str) -> str:
    message = f"legalnet-password-reset:{purpose}:{value}".encode("utf-8")
    return hmac.new(
        SECRET_KEY.encode("utf-8"),
        message,
        hashlib.sha256
    ).hexdigest()


def _aware_utc(value):
    if value.tzinfo is None:
        return value.replace(tzinfo=timezone.utc)
    return value.astimezone(timezone.utc)


def check_password_reset_rate_limit(
    db: Session,
    email: str,
    client_ip: str
) -> bool:
    if db.in_transaction():
        raise RuntimeError(
            "يجب استدعاء محدد الطلبات بجلسة لا تحتوي على معاملة مفتوحة."
        )

    now = datetime.datetime.now(timezone.utc)

    email_hash = _password_reset_hash("email", email.strip().lower())
    ip_hash = _password_reset_hash("ip", client_ip)

    dialect = db.get_bind().dialect.name

    try:
        if dialect == "sqlite":
            db.execute(text("BEGIN IMMEDIATE"))

        elif dialect == "postgresql":
            lock_values = []

            for purpose, value in (
                ("email-lock", email_hash),
                ("ip-lock", ip_hash)
            ):
                digest = _password_reset_hash(purpose, value)
                lock_value = int(digest[:16], 16)

                if lock_value >= 2**63:
                    lock_value -= 2**64

                lock_values.append(lock_value)

            for lock_value in sorted(set(lock_values)):
                db.execute(
                    text("SELECT pg_advisory_xact_lock(:lock_key)"),
                    {"lock_key": lock_value}
                )

        else:
            raise RuntimeError(
                f"قاعدة البيانات غير مدعومة للحماية: {dialect}"
            )

        ip_limit = db.query(PasswordResetIPLimit).filter(
            PasswordResetIPLimit.ip_hash == ip_hash
        ).first()

        if ip_limit is None:
            ip_limit = PasswordResetIPLimit(
                ip_hash=ip_hash,
                window_started_at=now,
                request_count=0
            )
            db.add(ip_limit)
            db.flush()

        ip_window = _aware_utc(ip_limit.window_started_at)

        if (now - ip_window).total_seconds() >= 3600:
            ip_limit.window_started_at = now
            ip_limit.request_count = 0

        ip_limit.request_count += 1

        if ip_limit.request_count > 10:
            db.commit()
            return False

        email_limit = db.query(PasswordResetRequestLimit).filter(
            PasswordResetRequestLimit.email_hash == email_hash
        ).first()

        if email_limit is None:
            email_limit = PasswordResetRequestLimit(
                email_hash=email_hash,
                window_started_at=now,
                last_sent_at=now - timedelta(seconds=60),
                send_count=0
            )
            db.add(email_limit)
            db.flush()

        email_window = _aware_utc(email_limit.window_started_at)
        last_sent = _aware_utc(email_limit.last_sent_at)

        if (now - email_window).total_seconds() >= 3600:
            email_limit.window_started_at = now
            email_limit.send_count = 0

        if (
            (now - last_sent).total_seconds() < 60
            or email_limit.send_count >= 3
        ):
            db.commit()
            return False

        email_limit.last_sent_at = now
        email_limit.send_count += 1

        db.commit()
        return True

    except Exception:
        db.rollback()
        raise


def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security), db: Session = Depends(get_db)):
    token = credentials.credentials
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        user_id = payload.get("sub")
        token_version = payload.get("token_version", 0)
        if (
            not user_id
            or type(token_version) is not int
            or token_version < 0
        ):
            raise HTTPException(401, "توكن غير صالح")
    except InvalidTokenError:
        raise HTTPException(401, "توكن غير صالح")
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(401, "مستخدم غير موجود")
    if not user.is_active:
        raise HTTPException(403, "الحساب معطل")
    if token_version != user.token_version:
        raise HTTPException(401, "انتهت صلاحية الجلسة، يرجى تسجيل الدخول مجدداً")
    return user

def require_admin(current_user: User = Depends(get_current_user)):
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(403, "صلاحية مشرف مطلوبة")
    return current_user

# ============================================================
# 6. تطبيق FastAPI
# ============================================================
app = FastAPI(title="LegalNet", version="9.0 (النهائي)")
os.makedirs("uploads", exist_ok=True)
app.mount("/static", StaticFiles(directory="static", html=True), name="static")
app.mount("/wallet", StaticFiles(directory="wallet_test/wallet-app/dist", html=True), name="wallet")


class WalletLinkGrantRequest(BaseModel):
    pass


class WalletLinkChallengeRequest(BaseModel):
    grant_token: str
    network_code: str
    address: str
    account_index: int = 0

    class Config:
        extra = "forbid"


class WalletLinkVerifyRequest(BaseModel):
    challenge_id: str
    signature: str

    class Config:
        extra = "forbid"


@app.post("/api/wallet/link/grant")
def create_wallet_link_grant(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    now = datetime.datetime.now(timezone.utc)
    raw_token = secrets.token_urlsafe(32)
    token_hash = hashlib.sha256(raw_token.encode()).hexdigest()

    grant = WalletIntegrationGrant(
        token_hash=token_hash,
        user_id=current_user.id,
        purpose="wallet_link",
        expires_at=now + timedelta(seconds=60)
    )

    db.add(grant)
    db.commit()

    return {
        "grant_token": raw_token,
        "purpose": "wallet_link",
        "expires_in": 60
    }


@app.post("/api/wallet/link/challenge")
def create_wallet_link_challenge(
    data: WalletLinkChallengeRequest,
    db: Session = Depends(get_db)
):
    if not data.grant_token or len(data.grant_token) > 200:
        raise HTTPException(401, "رمز الربط غير صالح")

    token_hash = hashlib.sha256(
        data.grant_token.encode()
    ).hexdigest()

    now = datetime.datetime.now(timezone.utc)

    grant = db.query(WalletIntegrationGrant).filter(
        WalletIntegrationGrant.token_hash == token_hash,
        WalletIntegrationGrant.purpose == "wallet_link"
    ).with_for_update().first()

    if not grant or grant.used_at is not None or grant.expires_at <= now:
        raise HTTPException(401, "رمز الربط منتهي أو مستخدم")

    if isinstance(data.account_index, bool) or not 0 <= data.account_index < 100:
        raise HTTPException(400, "رقم الحساب غير صالح")

    network = data.network_code.strip().upper()
    address = data.address.strip()

    if network == "BSC":
        if not re.fullmatch(r"0x[a-fA-F0-9]{40}", address):
            raise HTTPException(400, "عنوان BSC غير صالح")
        chain_id = "56"

    elif network == "TRON":
        if not re.fullmatch(r"T[1-9A-HJ-NP-Za-km-z]{33}", address):
            raise HTTPException(400, "عنوان TRON غير صالح")
        chain_id = "mainnet"

    else:
        raise HTTPException(400, "الشبكة غير مدعومة")

    user = db.query(User).filter(
        User.id == grant.user_id,
        User.is_active == 1
    ).first()

    if not user:
        raise HTTPException(401, "الحساب غير متاح")

    grant.used_at = now

    expires_at = now + timedelta(minutes=5)
    nonce = secrets.token_urlsafe(32)
    challenge_id = str(uuid.uuid4())

    db.query(WalletLinkChallenge).filter(
        WalletLinkChallenge.user_id == user.id,
        WalletLinkChallenge.network_code == network,
        WalletLinkChallenge.address == address,
        WalletLinkChallenge.used_at.is_(None)
    ).update(
        {"used_at": now.replace(tzinfo=None)},
        synchronize_session=False
    )

    message = "\n".join([
        "LegalNet Wallet Ownership Verification",
        "Purpose: link_wallet",
        "Challenge ID: " + challenge_id,
        "User ID: " + str(user.id),
        "Network: " + network,
        "Chain ID: " + chain_id,
        "Address: " + address,
        "Account Index: " + str(data.account_index),
        "Nonce: " + nonce,
        "Issued At: " + now.isoformat(),
        "Expires At: " + expires_at.isoformat(),
        "This signature does not authorize any transaction."
    ])

    challenge = WalletLinkChallenge(
        id=challenge_id,
        user_id=user.id,
        network_code=network,
        chain_id=chain_id,
        address=address,
        account_index=data.account_index,
        nonce=nonce,
        message=message,
        expires_at=expires_at.replace(tzinfo=None)
    )

    db.add(challenge)
    db.commit()

    return {
        "challenge_id": challenge_id,
        "message": message,
        "network_code": network,
        "chain_id": chain_id,
        "address": address,
        "expires_at": expires_at.isoformat()
    }


@app.post("/api/wallet/link/verify")
def verify_wallet_link(
    data: WalletLinkVerifyRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if not data.signature or len(data.signature) > 200:
        raise HTTPException(400, "التوقيع غير صالح")

    challenge = db.query(WalletLinkChallenge).filter(
        WalletLinkChallenge.id == data.challenge_id,
        WalletLinkChallenge.user_id == current_user.id
    ).first()

    if not challenge:
        raise HTTPException(404, "التحدي غير موجود")

    now = datetime.datetime.now(timezone.utc)

    def expiry_utc(value):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)

    if challenge.used_at is not None:
        raise HTTPException(409, "التحدي مستخدم سابقاً")

    if challenge.account_index is None:
        raise HTTPException(400, "رقم الحساب غير محفوظ في التحدي")

    if expiry_utc(challenge.expires_at) <= now:
        raise HTTPException(410, "انتهت صلاحية التحدي")

    if not challenge.message:
        raise HTTPException(400, "رسالة التحدي غير موجودة")

    # لا نرسل إلا الرسالة والتوقيع والشبكة إلى خدمة التحقق.
    secret_path = os.path.join(
        os.path.expanduser("~"),
        ".legalnet-wallet-verifier-secret"
    )

    try:
        with open(secret_path, "r", encoding="utf-8") as secret_file:
            internal_secret = secret_file.read().strip()

        if not re.fullmatch(r"[a-fA-F0-9]{64}", internal_secret):
            raise ValueError("Invalid internal secret")

        payload = json.dumps({
            "network": challenge.network_code,
            "message": challenge.message,
            "signature": data.signature
        }).encode("utf-8")

        request = urllib.request.Request(
            "http://127.0.0.1:4174/verify",
            data=payload,
            headers={
                "Content-Type": "application/json",
                "X-LegalNet-Internal-Key": internal_secret
            },
            method="POST"
        )

        with urllib.request.urlopen(request, timeout=4) as response:
            if response.status != 200:
                raise ValueError("Verifier rejected request")
            result = json.loads(response.read(4096))

    except urllib.error.HTTPError as exc:
        if exc.code in (400, 401):
            raise HTTPException(400, "التوقيع غير صحيح")
        raise HTTPException(503, "خدمة التحقق غير متاحة")
    except Exception:
        raise HTTPException(503, "تعذر الاتصال بخدمة التحقق")

    if (
        result.get("valid") is not True
        or result.get("network") != challenge.network_code
        or not isinstance(result.get("address"), str)
    ):
        raise HTTPException(400, "تعذر إثبات ملكية العنوان")

    recovered_address = result["address"]

    if challenge.network_code == "BSC":
        address_matches = (
            recovered_address.lower() == challenge.address.lower()
        )
        derivation_path = "m/44'/60'/0'/0/" + str(challenge.account_index)
    else:
        address_matches = recovered_address == challenge.address
        derivation_path = "m/44'/195'/0'/0/" + str(challenge.account_index)

    if not address_matches:
        raise HTTPException(400, "التوقيع لا يطابق عنوان المحفظة")

    # إعادة قفل التحدي وفحصه داخل معاملة قاعدة بيانات واحدة.
    try:
        locked = db.query(WalletLinkChallenge).filter(
            WalletLinkChallenge.id == data.challenge_id,
            WalletLinkChallenge.user_id == current_user.id
        ).with_for_update().first()

        if (
            not locked
            or locked.used_at is not None
            or expiry_utc(locked.expires_at) <= datetime.datetime.now(timezone.utc)
        ):
            db.rollback()
            raise HTTPException(409, "التحدي انتهى أو استُخدم")

        db.query(WalletLinkChallenge).filter(
            WalletLinkChallenge.id == locked.id
        ).update(
            {"used_at": datetime.datetime.now(timezone.utc).replace(tzinfo=None)},
            synchronize_session=False
        )

        wallet_address = db.query(UserWalletAddress).filter(
            UserWalletAddress.user_id == current_user.id,
            UserWalletAddress.network_code == locked.network_code,
            UserWalletAddress.address == locked.address
        ).first()

        verified_at = datetime.datetime.now(timezone.utc).replace(tzinfo=None)

        if wallet_address:
            wallet_address.chain_id = locked.chain_id
            wallet_address.account_index = locked.account_index
            wallet_address.derivation_path = derivation_path
            wallet_address.verified_at = verified_at
            wallet_address.is_active = 1
        else:
            wallet_address = UserWalletAddress(
                user_id=current_user.id,
                network_code=locked.network_code,
                chain_id=locked.chain_id,
                address=locked.address,
                account_index=locked.account_index,
                derivation_path=derivation_path,
                verified_at=verified_at,
                is_active=1
            )
            db.add(wallet_address)

        db.commit()

    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر حفظ عنوان المحفظة")

    return {
        "verified": True,
        "network_code": challenge.network_code,
        "chain_id": challenge.chain_id,
        "address": challenge.address,
        "account_index": challenge.account_index,
        "message": "تم إثبات ملكية عنوان المحفظة بنجاح"
    }



@app.get("/users/me")
def get_my_account(current_user=Depends(get_current_user)):
    return {
        "id": current_user.id,
        "name": current_user.full_name,
        "email": current_user.email,
        "role": current_user.role.value
    }

# Public uploads access disabled

# ============================================================
# 7. دوال مساعدة
# ============================================================
def log_activity(user_id, action, details, ip=None):
    db = SessionLocal()
    log = ActivityLog(user_id=user_id, action=action, details=details, ip=ip)
    db.add(log)
    db.commit()
    db.close()

def send_notification_to_user(
    user_id, title, content, db=None,
    notification_type=None, target_type=None,
    target_id=None, dedupe_key=None
):
    close_db = db is None

    if close_db:
        db = SessionLocal()

    try:
        if dedupe_key:
            existing = db.query(UserNotification).filter(
                UserNotification.dedupe_key == dedupe_key
            ).first()
            if existing:
                return existing.id

        notif = UserNotification(
            user_id=user_id,
            title=title,
            content=content,
            notification_type=notification_type,
            target_type=target_type,
            target_id=target_id,
            dedupe_key=dedupe_key
        )
        db.add(notif)
        db.commit()
        return notif.id

    except Exception:
        db.rollback()
        raise

    finally:
        if close_db:
            db.close()

# ============================================================
# 8. نقاط الصفحات (Frontend)
# ============================================================
@app.get("/sw.js")
async def service_worker():
    return FileResponse(
        "static/sw.js",
        media_type="application/javascript",
        headers={
            "Service-Worker-Allowed": "/",
            "Cache-Control": "no-cache"
        }
    )

@app.get("/")
async def root(): return FileResponse("static/index.html")


@app.post("/api/public/track-visit")
def track_public_visit(
    request: Request,
    response: Response,
    db: Session = Depends(get_db)
):
    visitor_id = request.cookies.get("legalnet_visitor")
    visit_id = request.cookies.get("legalnet_visit")

    if not visitor_id or len(visitor_id) > 128:
        visitor_id = secrets.token_urlsafe(32)

    if not visit_id or len(visit_id) > 128:
        visit_id = secrets.token_urlsafe(32)

    visitor_hash = hmac.new(
        SECRET_KEY.encode(), visitor_id.encode(), hashlib.sha256
    ).hexdigest()

    visit_hash = hmac.new(
        SECRET_KEY.encode(), visit_id.encode(), hashlib.sha256
    ).hexdigest()

    try:
        visitor_result = db.execute(
            pg_insert(SiteVisitor)
            .values(visitor_hash=visitor_hash)
            .on_conflict_do_nothing(
                index_elements=[SiteVisitor.visitor_hash]
            )
        )

        db.execute(
            pg_insert(SiteVisit)
            .values(
                visitor_hash=visitor_hash,
                visit_key=visit_hash
            )
            .on_conflict_do_nothing(
                index_elements=[SiteVisit.visit_key]
            )
        )

        if visitor_result.rowcount == 1:
            db.add(Notification(
                title="👁️ زائر جديد",
                content="تم تسجيل زائر جديد على الصفحة الرئيسية."
            ))

        db.commit()

    except Exception:
        db.rollback()
        warnings.warn("تعذر تسجيل زيارة الموقع")
        raise HTTPException(503, "تعذر تسجيل الزيارة مؤقتاً")

    secure_cookie = request.headers.get(
        "x-forwarded-proto", request.url.scheme
    ).split(",")[0].strip().lower() == "https"

    response.set_cookie(
        "legalnet_visitor",
        visitor_id,
        max_age=31536000,
        httponly=True,
        secure=secure_cookie,
        samesite="lax",
        path="/"
    )

    response.set_cookie(
        "legalnet_visit",
        visit_id,
        httponly=True,
        secure=secure_cookie,
        samesite="lax",
        path="/"
    )

    return {"ok": True}


@app.get("/api/public/stats")
def public_site_stats(db: Session = Depends(get_db)):
    today_start = datetime.datetime.now(timezone.utc).replace(
        hour=0, minute=0, second=0, microsecond=0
    )

    accounts = db.query(User).filter(
        User.role != UserRole.ADMIN
    ).count()

    return {
        "accounts": accounts,
        "visits": db.query(SiteVisit).count(),
        "unique_visitors": db.query(SiteVisitor).count(),
        "visits_today": db.query(SiteVisit).filter(
            SiteVisit.created_at >= today_start
        ).count()
    }

@app.get("/admin")
async def admin_page(): return FileResponse("static/admin.html")

@app.get("/user")
async def user_page(): return FileResponse("static/user.html")

@app.get("/client_dashboard")
async def client_dashboard(): return FileResponse("static/client_dashboard.html")

@app.get("/lawyer_dashboard")
async def lawyer_dashboard(): return FileResponse("static/lawyer_dashboard.html")

@app.get("/favicon.ico", include_in_schema=False)
async def favicon():
    svg = '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 100 100"><text y=".9em" font-size="90" fill="#f5c27b">⚖️</text></svg>'
    return Response(content=svg, media_type="image/svg+xml")

# ============================================================
# 9. نقاط المصادقة
# ============================================================

# إصدار الاتفاقية يُقرأ من جدول agreement_versions


@app.post("/auth/register")
async def register(
    name: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form(...),
    city: Optional[str] = Form(None),
    country: Optional[str] = Form(None),
    years_experience: Optional[int] = Form(0),
    specialties: Optional[str] = Form(""),
    supervisor_id: Optional[str] = Form(None),
    trainee_city: Optional[str] = Form(None),
    accept_agreement: Optional[str] = Form(None),
    agreement_version: Optional[str] = Form(None),
    university_cert: Optional[UploadFile] = File(None),
    bar_card: Optional[UploadFile] = File(None),
    db: Session = Depends(get_db)
):
    uploads = [university_cert, bar_card]
    saved_paths = []

    try:
        name = name.strip()
        email = email.strip().lower()

        if accept_agreement not in ("1", "true", "on"):
            raise HTTPException(
                400,
                "يجب الموافقة على اتفاقية المستخدم قبل التسجيل"
            )

        active_agreement = db.query(AgreementVersion).filter(
            AgreementVersion.status == "approved"
        ).order_by(AgreementVersion.approved_at.desc()).first()

        if not active_agreement:
            raise HTTPException(
                503,
                "التسجيل غير متاح حالياً لعدم وجود اتفاقية معتمدة"
            )

        current_hash = get_agreement_file_hash()
        if (
            not active_agreement.content_sha256
            or not hmac.compare_digest(
                active_agreement.content_sha256,
                current_hash
            )
        ):
            raise HTTPException(
                503,
                "نص الاتفاقية تغير. يلزم اعتماد إصدار جديد قبل التسجيل"
            )

        if agreement_version != active_agreement.version:
            raise HTTPException(
                400,
                "إصدار الاتفاقية غير صالح أو قديم. يرجى تحديث الصفحة"
            )

        if not name:
            raise HTTPException(400, "الاسم مطلوب")

        if not email or "@" not in email:
            raise HTTPException(400, "البريد الإلكتروني غير صالح")

        if len(password) < 6 or len(password) > 128:
            raise HTTPException(
                400,
                "كلمة المرور يجب أن تكون بين 6 و128 حرفاً"
            )

        try:
            role_enum = UserRole(role)
        except ValueError:
            raise HTTPException(400, "نوع الحساب غير صالح")

        if role_enum not in (
            UserRole.LAWYER,
            UserRole.TRAINEE,
            UserRole.CLIENT
        ):
            raise HTTPException(403, "هذا النوع من الحسابات غير متاح للتسجيل العام")

        if role_enum == UserRole.TRAINEE and bar_card:
            raise HTTPException(400, "بطاقة النقابة غير مطلوبة لحساب المتدرب")

        if role_enum == UserRole.CLIENT and any(uploads):
            raise HTTPException(400, "لا يمكن إرفاق مستندات بهذا النوع من الحسابات")

        if db.query(User).filter(User.email == email).first():
            raise HTTPException(400, "البريد موجود مسبقاً")

        if role_enum == UserRole.TRAINEE and supervisor_id:
            supervisor = db.query(Lawyer).filter(
                Lawyer.id == supervisor_id
            ).first()

            if not supervisor:
                raise HTTPException(400, "معرف المحامي المشرف غير صحيح")

        documents_to_save = []

        if role_enum == UserRole.LAWYER:
            if university_cert:
                documents_to_save.append(
                    (university_cert, DocumentType.UNIVERSITY_CERT)
                )

            if bar_card:
                documents_to_save.append(
                    (bar_card, DocumentType.BAR_CARD)
                )

        elif role_enum == UserRole.TRAINEE and university_cert:
            documents_to_save.append(
                (university_cert, DocumentType.UNIVERSITY_CERT)
            )

        max_size = 5 * 1024 * 1024

        # فحص جميع المستندات قبل إنشاء الحساب
        validated_documents = []

        for upload, document_type in documents_to_save:
            content = await upload.read(max_size + 1)

            if not content:
                raise HTTPException(400, "أحد المستندات المرفقة فارغ")

            if len(content) > max_size:
                raise HTTPException(413, "حجم المستند يتجاوز 5 ميغابايت")

            if content.startswith(b"%PDF-"):
                if not has_pdf_markers(content):
                    raise HTTPException(400, "ملف PDF لا يحتوي على مؤشرات الصيغة الأساسية")

                extension = "pdf"

            else:
                try:
                    with Image.open(BytesIO(content)) as image:
                        image.verify()

                    with Image.open(BytesIO(content)) as image:
                        if image.format == "JPEG":
                            extension = "jpg"
                        elif image.format == "PNG":
                            extension = "png"
                        else:
                            raise HTTPException(
                                400,
                                "يسمح فقط بملفات PDF وJPEG وPNG"
                            )

                except HTTPException:
                    raise

                except Exception:
                    raise HTTPException(
                        400,
                        "محتوى المستند غير صالح أو غير مدعوم"
                    )

            original_name = os.path.basename(
                (upload.filename or "").replace("\\", "/")
            ).strip()[:255]

            if not original_name:
                original_name = f"document.{extension}"

            validated_documents.append({
                "content": content,
                "extension": extension,
                "file_name": original_name,
                "doc_type": document_type
            })

        # حفظ الملفات ثم إنشاء الحساب ضمن معاملة واحدة
        try:
            os.makedirs("uploads", exist_ok=True)

            for document in validated_documents:
                file_path = os.path.join(
                    "uploads",
                    f"{uuid.uuid4().hex}.{document['extension']}"
                )

                with open(file_path, "xb") as output:
                    saved_paths.append(file_path)
                    output.write(document["content"])

                os.chmod(file_path, 0o600)

                document["file_path"] = file_path

            user = User(
                email=email,
                hashed_password=pwd_context.hash(password),
                full_name=name,
                role=role_enum,
                is_active=0
            )

            db.add(user)
            db.flush()

            db.add(UserAgreementAcceptance(
                user_id=user.id,
                agreement_version=active_agreement.version,
                accepted_at=datetime.datetime.now(timezone.utc)
            ))

            if role_enum == UserRole.CLIENT:
                db.add(Client(user_id=user.id))

            elif role_enum == UserRole.LAWYER:
                db.add(Lawyer(
                    user_id=user.id,
                    city=city or "",
                    country=country or "",
                    years_experience=years_experience or 0,
                    specialties=specialties or "",
                    bio=""
                ))

            elif role_enum == UserRole.TRAINEE:
                db.add(Trainee(
                    user_id=user.id,
                    supervisor_id=supervisor_id,
                    city=trainee_city or ""
                ))

            for document in validated_documents:
                db.add(UserDocument(
                    user_id=user.id,
                    doc_type=document["doc_type"],
                    file_name=document["file_name"],
                    file_path=document["file_path"]
                ))

            db.commit()

        except Exception:
            db.rollback()

            for file_path in saved_paths:
                try:
                    if os.path.isfile(file_path):
                        os.remove(file_path)
                except OSError:
                    pass

            raise HTTPException(
                500,
                "تعذر إتمام التسجيل، حاول مرة أخرى"
            )

        # الإشعارات مستقلة عن نجاح التسجيل
        try:
            admins = db.query(User).filter(
                User.role == UserRole.ADMIN
            ).all()
        except Exception:
            db.rollback()
            warnings.warn("تعذر جلب المشرفين لإرسال إشعارات التسجيل")
        else:
            for admin in admins:
                try:
                    send_notification_to_user(
                        admin.id,
                        "📝 طلب تسجيل جديد",
                        f"قام {name} بالتسجيل كـ {role}. يرجى مراجعة طلبات التوثيق.",
                        db
                    )
                except Exception:
                    db.rollback()
                    warnings.warn(
                        f"تعذر إرسال إشعار التسجيل إلى المشرف رقم {admin.id}"
                    )

        try:
            db.add(Notification(
                title="📝 تسجيل حساب جديد",
                content=f"تم تسجيل حساب جديد باسم {name} ونوع الحساب {role}."
            ))
            db.commit()
        except Exception:
            db.rollback()
            warnings.warn("تعذر حفظ إشعار التسجيل في سجل الإدارة")

        return {
            "msg": "تم التسجيل بنجاح، ينتظر التفعيل من المشرف",
            "user_id": user.id
        }

    finally:
        for upload in uploads:
            if upload:
                try:
                    await upload.close()
                except Exception:
                    pass


@app.post("/auth/forgot-password")
def forgot_password(request: Request, data: dict, db: Session = Depends(get_db)):
    email = data.get("email")

    if not isinstance(email, str):
        raise HTTPException(400, "يرجى إدخال بريد إلكتروني صالح.")

    email = email.strip().lower()

    import re
    if len(email) > 254 or not re.fullmatch(
        r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
        email
    ):
        raise HTTPException(400, "يرجى إدخال بريد إلكتروني صالح.")

    # فحص إعدادات SMTP قبل البحث عن المستخدم لمنع كشف وجود البريد.
    try:
        get_smtp_settings(db)
        db.rollback()
    except Exception:
        raise HTTPException(
            503,
            "خدمة استعادة كلمة المرور غير مهيأة حالياً."
        )

    client_ip = request.client.host if request.client else "unknown"

    try:
        allowed = check_password_reset_rate_limit(
            db, email, client_ip
        )
    except Exception:
        raise HTTPException(
            503,
            "تعذر معالجة الطلب حالياً. حاول لاحقاً."
        )

    if not allowed:
        raise HTTPException(
            429,
            "تجاوزت الحد المسموح للطلبات. حاول لاحقاً."
        )

    user = db.query(User).filter(User.email == email).first()

    generic_message = (
        "إذا كان البريد مسجلاً لدينا، فستصلك رسالة تحتوي على رمز الاستعادة."
    )

    if not user:
        return {"message": generic_message}

    now = datetime.datetime.now(timezone.utc)
    otp = f"{secrets.randbelow(1_000_000):06d}"

    token = PasswordResetToken(
        user_id=user.id,
        token_hash=_password_reset_hash("otp", f"{user.id}:{otp}"),
        expires_at=now + timedelta(minutes=10),
        attempts=0,
        used=0
    )

    try:
        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used == 0
        ).update(
            {"used": 1},
            synchronize_session=False
        )

        db.add(token)
        db.commit()
        db.refresh(token)

    except Exception:
        db.rollback()
        raise HTTPException(
            503,
            "تعذر معالجة الطلب حالياً. حاول لاحقاً."
        )

    try:
        send_password_reset_email(user.email, otp, db)

    except Exception:
        try:
            token.used = 1
            db.commit()
        except Exception:
            db.rollback()

        raise HTTPException(
            503,
            "تعذر إرسال رسالة الاستعادة حالياً. حاول لاحقاً."
        )

    return {"message": generic_message}



@app.post("/auth/verify-reset-otp")
def verify_reset_otp(data: dict, db: Session = Depends(get_db)):
    email = data.get("email")
    otp = data.get("otp")

    if (
        not isinstance(email, str)
        or not isinstance(otp, str)
        or not email.strip()
        or len(otp) != 6
        or not otp.isdigit()
    ):
        raise HTTPException(400, "رمز التحقق غير صالح أو منتهي.")

    email = email.strip().lower()

    user = db.query(User).filter(User.email == email).first()

    if not user:
        raise HTTPException(400, "رمز التحقق غير صالح أو منتهي.")

    try:
        query = db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used == 0
        ).order_by(
            PasswordResetToken.created_at.desc()
        ).with_for_update()

        reset_token = query.first()

        if not reset_token:
            raise HTTPException(
                400, "رمز التحقق غير صالح أو منتهي."
            )

        now = datetime.datetime.now(timezone.utc)

        if _aware_utc(reset_token.expires_at) <= now:
            reset_token.used = 1
            db.commit()
            raise HTTPException(
                400, "رمز التحقق غير صالح أو منتهي."
            )

        if reset_token.attempts >= 5:
            reset_token.used = 1
            db.commit()
            raise HTTPException(
                400, "رمز التحقق غير صالح أو منتهي."
            )

        expected_hash = _password_reset_hash(
            "otp", f"{user.id}:{otp}"
        )

        if not hmac.compare_digest(
            reset_token.token_hash, expected_hash
        ):
            reset_token.attempts += 1

            if reset_token.attempts >= 5:
                reset_token.used = 1

            db.commit()

            raise HTTPException(
                400, "رمز التحقق غير صالح أو منتهي."
            )

        grant_value = secrets.token_urlsafe(32)

        grant = PasswordResetGrant(
            token_hash=_password_reset_hash(
                "grant", grant_value
            ),
            user_id=user.id,
            expires_at=now + timedelta(minutes=10),
            used=0
        )

        reset_token.used = 1
        db.add(grant)
        db.commit()

        return {
            "message": "تم التحقق بنجاح.",
            "reset_token": grant_value,
            "expires_in": 600
        }

    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            503, "تعذر معالجة طلب التحقق حالياً."
        )



@app.post("/auth/reset-password")
def reset_password(data: dict, db: Session = Depends(get_db)):
    reset_token = data.get("reset_token")
    new_password = data.get("new_password")

    if (
        not isinstance(reset_token, str)
        or not isinstance(new_password, str)
        or not 20 <= len(reset_token) <= 512
        or not 6 <= len(new_password) <= 128
    ):
        raise HTTPException(
            400, "طلب استعادة كلمة المرور غير صالح أو منتهي."
        )

    token_hash = _password_reset_hash("grant", reset_token)

    try:
        grant = db.query(PasswordResetGrant).filter(
            PasswordResetGrant.token_hash == token_hash
        ).with_for_update().first()

        if not grant or grant.used:
            raise HTTPException(
                400, "طلب استعادة كلمة المرور غير صالح أو منتهي."
            )

        now = datetime.datetime.now(timezone.utc)

        if _aware_utc(grant.expires_at) <= now:
            grant.used = 1
            db.commit()
            raise HTTPException(
                400, "طلب استعادة كلمة المرور غير صالح أو منتهي."
            )

        user = db.query(User).filter(
            User.id == grant.user_id
        ).with_for_update().first()

        if not user:
            raise HTTPException(
                400, "طلب استعادة كلمة المرور غير صالح أو منتهي."
            )

        user.hashed_password = pwd_context.hash(new_password)
        user.token_version += 1
        grant.used = 1

        db.query(PasswordResetGrant).filter(
            PasswordResetGrant.user_id == user.id,
            PasswordResetGrant.token_hash != token_hash,
            PasswordResetGrant.used == 0
        ).update(
            {"used": 1},
            synchronize_session=False
        )

        db.query(PasswordResetToken).filter(
            PasswordResetToken.user_id == user.id,
            PasswordResetToken.used == 0
        ).update(
            {"used": 1},
            synchronize_session=False
        )

        db.commit()

        return {"message": "تم تغيير كلمة المرور بنجاح."}

    except HTTPException:
        raise
    except Exception:
        db.rollback()
        raise HTTPException(
            503, "تعذر تغيير كلمة المرور حالياً."
        )


@app.post("/auth/login")
def login(data: dict, db: Session = Depends(get_db)):
    email = data.get("email")
    password = data.get("password")

    if not isinstance(email, str) or not isinstance(password, str):
        raise HTTPException(400, "البريد وكلمة المرور مطلوبان")

    email = email.strip().lower()

    if not email or not password:
        raise HTTPException(400, "البريد وكلمة المرور مطلوبان")

    user = db.query(User).filter(User.email == email).first()
    if not user or not pwd_context.verify(password, user.hashed_password):
        raise HTTPException(401, "بريد أو كلمة مرور خاطئة")
    if not user.is_active:
        raise HTTPException(403, "الحساب معطل، يرجى التواصل مع المشرف")
    token = create_access_token({
        "sub": user.id,
        "token_version": user.token_version
    })
    return {"access_token": token, "token_type": "bearer", "user_id": user.id, "role": user.role}

# ============================================================
# 10. نقاط المستخدم العام
# ============================================================
@app.get("/lawyers/search")
def search_lawyers(name: Optional[str]=None, city: Optional[str]=None, specialty: Optional[str]=None, min_exp: Optional[int]=0, current_user=Depends(get_current_user), db=Depends(get_db)):
    q = db.query(Lawyer).join(User).filter(User.is_active == 1)
    if name: q = q.filter(User.full_name.ilike(f"%{name}%"))
    if city: q = q.filter(Lawyer.city.ilike(f"%{city}%"))
    if specialty: q = q.filter(Lawyer.specialties.ilike(f"%{specialty}%"))
    if min_exp: q = q.filter(Lawyer.years_experience >= min_exp)
    return [{"id": l.id, "name": l.user.full_name, "city": l.city, "specialties": l.specialties, "years_experience": l.years_experience} for l in q.all()]

@app.get("/lawyers/my-profile")
def get_my_lawyer_profile(current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    lawyer = db.query(Lawyer).filter(Lawyer.user_id == current_user.id).first()
    if not lawyer:
        lawyer = Lawyer(user_id=current_user.id, city="غير محدد", country="غير محدد", years_experience=0, specialties="", bio="", working_hours="")
        db.add(lawyer); db.commit(); db.refresh(lawyer)
    user = db.query(User).filter(User.id == lawyer.user_id).first()
    return {"id": lawyer.id, "name": user.full_name, "email": user.email, "bio": lawyer.bio or "", "city": lawyer.city or "", "country": lawyer.country or "", "years_experience": lawyer.years_experience or 0, "specialties": lawyer.specialties or "", "working_hours": lawyer.working_hours or "", "has_profile_image": bool(lawyer.profile_image), "is_verified": user.is_verified or 0}

@app.get("/lawyers/my-profile/image")
def get_my_profile_image(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")

    lawyer = db.query(Lawyer).filter(
        Lawyer.user_id == current_user.id
    ).first()

    if not lawyer or not lawyer.profile_image:
        raise HTTPException(404, "الصورة الشخصية غير موجودة")

    uploads_root = os.path.realpath("uploads")
    file_path = os.path.realpath(lawyer.profile_image)

    if os.path.commonpath([uploads_root, file_path]) != uploads_root:
        raise HTTPException(403, "مسار الملف غير مسموح")

    if not os.path.isfile(file_path):
        raise HTTPException(404, "ملف الصورة غير موجود")

    return FileResponse(file_path)


@app.put("/lawyers/profile/full")
def update_lawyer_profile_full(data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    lawyer = db.query(Lawyer).filter(Lawyer.user_id == current_user.id).first()
    if not lawyer: raise HTTPException(404, "الملف غير موجود")
    for field in ["bio", "years_experience", "specialties", "working_hours"]:
        if field in data: setattr(lawyer, field, data[field])
    db.commit()
    return {"msg": "تم تحديث الملف الشخصي بنجاح"}

@app.post("/lawyers/profile/image")
async def upload_profile_image(
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")

    lawyer = db.query(Lawyer).filter(
        Lawyer.user_id == current_user.id
    ).first()

    if not lawyer:
        raise HTTPException(404, "الملف الشخصي غير موجود")

    max_size = 5 * 1024 * 1024
    content = await file.read(max_size + 1)

    if not content:
        raise HTTPException(400, "الملف فارغ")

    if len(content) > max_size:
        raise HTTPException(413, "حجم الصورة يتجاوز 5 ميغابايت")

    formats = {
        "JPEG": ("jpg", "JPEG"),
        "PNG": ("png", "PNG"),
        "WEBP": ("webp", "WEBP")
    }

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)

            with Image.open(BytesIO(content)) as img:
                detected_format = img.format

                if detected_format not in formats:
                    raise HTTPException(400, "صيغة الصورة غير مدعومة")

                if img.width * img.height > 20_000_000:
                    raise HTTPException(400, "أبعاد الصورة كبيرة جداً")

                img.verify()

            with Image.open(BytesIO(content)) as img:
                img.load()
                img = ImageOps.exif_transpose(img)

                if detected_format == "JPEG":
                    img = img.convert("RGB")

                output = BytesIO()

                if detected_format == "JPEG":
                    img.save(output, format="JPEG", quality=90, optimize=True)
                elif detected_format == "PNG":
                    img.save(output, format="PNG", optimize=True)
                else:
                    img.save(output, format="WEBP", quality=90)

                safe_content = output.getvalue()

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "ملف الصورة تالف أو غير صالح")

    ext, _ = formats[detected_format]
    os.makedirs("uploads", exist_ok=True)

    filename = f"profile_{uuid.uuid4().hex}.{ext}"
    file_path = os.path.join("uploads", filename)

    try:
        with open(file_path, "xb") as f:
            f.write(safe_content)

        lawyer.profile_image = file_path
        db.commit()

    except Exception:
        db.rollback()
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(500, "تعذر حفظ الصورة")

    return {"msg": "تم رفع الصورة بنجاح"}

@app.get("/lawyers/{lawyer_id}/profile/image")
def get_lawyer_profile_image(
    lawyer_id: str,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    lawyer = db.query(Lawyer).filter(Lawyer.id == lawyer_id).first()
    if not lawyer or not lawyer.profile_image:
        raise HTTPException(404, "صورة المحامي غير موجودة")

    uploads_root = os.path.realpath("uploads")
    image_path = os.path.realpath(lawyer.profile_image)

    if (
        os.path.commonpath([uploads_root, image_path]) != uploads_root
        or not os.path.isfile(image_path)
    ):
        raise HTTPException(404, "الصورة غير موجودة")

    media_types = {
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".png": "image/png",
        ".webp": "image/webp"
    }
    extension = os.path.splitext(image_path)[1].lower()
    media_type = media_types.get(extension)

    if not media_type:
        raise HTTPException(415, "صيغة الصورة غير مدعومة")

    return FileResponse(image_path, media_type=media_type)


@app.get("/lawyers/{lawyer_id}/profile")
def get_lawyer_profile(lawyer_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    lawyer = db.query(Lawyer).filter(Lawyer.id == lawyer_id).first()
    if not lawyer: raise HTTPException(404, "المحامي غير موجود")
    user = db.query(User).filter(User.id == lawyer.user_id).first()
    if not user: raise HTTPException(404, "المستخدم غير موجود")
    return {"id": lawyer.id, "name": user.full_name, "email": user.email, "bio": lawyer.bio, "city": lawyer.city, "country": lawyer.country, "years_experience": lawyer.years_experience, "specialties": lawyer.specialties, "working_hours": lawyer.working_hours, "has_profile_image": bool(lawyer.profile_image), "is_verified": user.is_verified}

# ============================================================
# 11. غرفة المكتب
# ============================================================
@app.get("/lawyers/room")
def get_or_create_room(current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    room = db.query(MeetingRoom).filter(MeetingRoom.lawyer_id == current_user.id).first()
    if not room:
        room = MeetingRoom(lawyer_id=current_user.id, room_name=f"مكتب {current_user.full_name}", room_url=f"https://meet.jit.si/legalnet_office_{current_user.id[:8]}")
        db.add(room); db.commit(); db.refresh(room)
    invitations = db.query(RoomInvitation).filter(RoomInvitation.room_id == room.id, RoomInvitation.status == "pending").all()
    invited_users = []
    for inv in invitations:
        user = db.query(User).filter(User.id == inv.invited_user_id).first()
        invited_users.append({"id": inv.id, "name": user.full_name if user else "غير معروف", "email": user.email if user else "", "role": inv.role, "status": inv.status})
    return {"id": room.id, "name": room.room_name, "url": room.room_url, "created_at": room.created_at, "invitations": invited_users}

@app.post("/lawyers/room/invite")
def invite_to_room(data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    email, role = data.get("email"), data.get("role", "client")
    if not email: raise HTTPException(400, "البريد الإلكتروني مطلوب")
    invited_user = db.query(User).filter(User.email == email).first()
    if not invited_user: raise HTTPException(404, "المستخدم غير موجود في النظام")
    room = db.query(MeetingRoom).filter(MeetingRoom.lawyer_id == current_user.id).first()
    if not room:
        room = MeetingRoom(lawyer_id=current_user.id, room_name=f"مكتب {current_user.full_name}", room_url=f"https://meet.jit.si/legalnet_office_{current_user.id[:8]}")
        db.add(room); db.commit(); db.refresh(room)
    existing = db.query(RoomInvitation).filter(RoomInvitation.room_id == room.id, RoomInvitation.invited_user_id == invited_user.id, RoomInvitation.status == "pending").first()
    if existing: raise HTTPException(400, "تم إرسال دعوة مسبقاً لهذا المستخدم")
    invitation = RoomInvitation(room_id=room.id, invited_user_id=invited_user.id, invited_by=current_user.id, role=role)
    db.add(invitation); db.commit(); db.refresh(invitation)
    send_notification_to_user(invited_user.id, "📩 دعوة لحضور غرفة المكتب", f"{current_user.full_name} يدعوك لغرفة المكتب (الدور: {role}). قم بتسجيل الدخول لقبول الدعوة.", db)
    return {"msg": f"تم إرسال الدعوة إلى {invited_user.full_name}", "invitation_id": invitation.id, "room_url": room.room_url}

@app.get("/lawyers/room/my-invitations")
def get_my_invitations(current_user=Depends(get_current_user), db=Depends(get_db)):
    invitations = db.query(RoomInvitation).filter(RoomInvitation.invited_user_id == current_user.id, RoomInvitation.status == "pending").all()
    result = []
    for inv in invitations:
        room = db.query(MeetingRoom).filter(MeetingRoom.id == inv.room_id).first()
        inviter = db.query(User).filter(User.id == inv.invited_by).first()
        if room and inviter:
            result.append({"id": inv.id, "room_name": room.room_name, "room_url": room.room_url, "invited_by": inviter.full_name, "role": inv.role, "status": inv.status, "created_at": inv.created_at})
    return result

@app.put("/lawyers/room/invitation/{invitation_id}")
def respond_invitation(invitation_id: str, data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    status = data.get("status")
    if status not in ["accepted", "rejected"]: raise HTTPException(400, "الحالة يجب أن تكون accepted أو rejected")
    invitation = db.query(RoomInvitation).filter(RoomInvitation.id == invitation_id).first()
    if not invitation: raise HTTPException(404, "الدعوة غير موجودة")
    if invitation.invited_user_id != current_user.id: raise HTTPException(403, "هذه الدعوة ليست موجهة لك")
    invitation.status = status; db.commit()
    send_notification_to_user(invitation.invited_by, "📩 رد على الدعوة", f"{current_user.full_name} قام بـ {status} الدعوة الخاصة بغرفة المكتب.", db)
    return {"msg": f"تم {status} الدعوة بنجاح"}

# ============================================================
# 12. التقويم
# ============================================================
@app.get("/lawyer/appointments")
def get_appointments(start: Optional[str]=None, end: Optional[str]=None, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    query = db.query(Appointment).filter(Appointment.lawyer_id == current_user.id)
    if start:
        try: query = query.filter(Appointment.start_time >= datetime.datetime.fromisoformat(start.replace('Z', '+00:00')))
        except: pass
    if end:
        try: query = query.filter(Appointment.end_time <= datetime.datetime.fromisoformat(end.replace('Z', '+00:00')))
        except: pass
    appointments = query.order_by(Appointment.start_time).all()
    result = []
    for app in appointments:
        invitee_name = None
        if app.invitee_id:
            user = db.query(User).filter(User.id == app.invitee_id).first()
            if user: invitee_name = user.full_name
        result.append({"id": app.id, "title": app.title, "description": app.description, "start": app.start_time.isoformat(), "end": app.end_time.isoformat(), "invitee_id": app.invitee_id, "invitee_name": invitee_name, "status": app.status, "created_at": app.created_at.isoformat()})
    return result

@app.post("/lawyer/appointments")
def create_appointment(data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    title, start_time, end_time, description, invitee_email = data.get("title"), data.get("start_time"), data.get("end_time"), data.get("description", ""), data.get("invitee_email")
    if not title or not start_time or not end_time: raise HTTPException(400, "العنوان ووقت البدء ووقت الانتهاء مطلوبة")
    try:
        start_dt = datetime.datetime.fromisoformat(start_time.replace('Z', '+00:00'))
        end_dt = datetime.datetime.fromisoformat(end_time.replace('Z', '+00:00'))
    except: raise HTTPException(400, "تنسيق الوقت غير صحيح")
    if start_dt >= end_dt: raise HTTPException(400, "وقت البدء يجب أن يكون قبل وقت الانتهاء")
    invitee_id = None
    if invitee_email:
        user = db.query(User).filter(User.email == invitee_email).first()
        if not user: raise HTTPException(404, "المستخدم غير موجود")
        invitee_id = user.id
    appointment = Appointment(lawyer_id=current_user.id, title=title, description=description, start_time=start_dt, end_time=end_dt, invitee_id=invitee_id)
    db.add(appointment); db.commit(); db.refresh(appointment)
    if invitee_id:
        send_notification_to_user(invitee_id, "📅 موعد جديد في التقويم", f"{current_user.full_name} أضاف موعداً بعنوان: {title} في {start_dt.strftime('%Y-%m-%d %H:%M')}", db)
    return {"msg": "تم إضافة الموعد بنجاح", "appointment_id": appointment.id, "start": appointment.start_time.isoformat(), "end": appointment.end_time.isoformat()}

@app.put("/lawyer/appointments/{appointment_id}")
def update_appointment(appointment_id: str, data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    appointment = db.query(Appointment).filter(Appointment.id == appointment_id).first()
    if not appointment: raise HTTPException(404, "الموعد غير موجود")
    if appointment.lawyer_id != current_user.id: raise HTTPException(403, "هذا الموعد ليس لك")
    if "title" in data: appointment.title = data["title"]
    if "description" in data: appointment.description = data["description"]
    if "status" in data:
        if data["status"] not in ["scheduled", "completed", "cancelled"]: raise HTTPException(400, "الحالة غير صالحة")
        appointment.status = data["status"]
    if "start_time" in data:
        try: appointment.start_time = datetime.datetime.fromisoformat(data["start_time"].replace('Z', '+00:00'))
        except: raise HTTPException(400, "تنسيق وقت البدء غير صحيح")
    if "end_time" in data:
        try: appointment.end_time = datetime.datetime.fromisoformat(data["end_time"].replace('Z', '+00:00'))
        except: raise HTTPException(400, "تنسيق وقت الانتهاء غير صحيح")
    appointment.updated_at = datetime.datetime.now(timezone.utc); db.commit()
    return {"msg": "تم تحديث الموعد بنجاح"}

@app.delete("/lawyer/appointments/{appointment_id}")
def delete_appointment(appointment_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.LAWYER: raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    appointment = db.query(Appointment).filter(Appointment.id == appointment_id).first()
    if not appointment: raise HTTPException(404, "الموعد غير موجود")
    if appointment.lawyer_id != current_user.id: raise HTTPException(403, "هذا الموعد ليس لك")
    db.delete(appointment); db.commit()
    return {"msg": "تم حذف الموعد بنجاح"}

# ============================================================
# 13. الاستشارات والرسائل
# ============================================================
@app.post("/consultations")
def create_consultation(data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.CLIENT:
        raise HTTPException(403, "إنشاء الاستشارات مخصص للعملاء فقط")

    client = db.query(Client).filter(
        Client.user_id == current_user.id
    ).first()

    if not client:
        raise HTTPException(404, "ملف العميل غير موجود")

    lawyer = db.query(Lawyer).filter(
        Lawyer.id == data.get("lawyer_id")
    ).first()

    if not lawyer:
        raise HTTPException(404, "المحامي غير موجود")

    lawyer_user = db.query(User).filter(
        User.id == lawyer.user_id
    ).first()

    if not lawyer_user or lawyer_user.role != UserRole.LAWYER or not lawyer_user.is_active:
        raise HTTPException(400, "المحامي غير متاح لاستقبال الاستشارات")

    subject = str(data.get("subject", "")).strip()
    if not subject:
        raise HTTPException(400, "موضوع الاستشارة مطلوب")

    cons = Consultation(
        client_id=client.id,
        lawyer_id=lawyer.id,
        subject=subject,
        description=data.get("description", "")
    )

    db.add(cons)
    db.commit()
    db.refresh(cons)

    return {"msg": "تم إرسال الاستشارة", "consultation_id": cons.id}

@app.put("/consultations/{cons_id}")
def update_consultation_status(
    cons_id: str,
    status: ConsultationStatus,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "تحديث حالة الاستشارة مخصص للمحامي المسؤول")

    lawyer = db.query(Lawyer).filter(
        Lawyer.user_id == current_user.id
    ).first()

    if not lawyer:
        raise HTTPException(404, "ملف المحامي غير موجود")

    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    if cons.lawyer_id != lawyer.id:
        raise HTTPException(403, "لا يمكنك تحديث استشارة غير مسندة إليك")

    cons.status = status
    db.commit()

    return {"msg": f"تم تحديث الحالة إلى {status}"}


@app.post("/consultations/{cons_id}/offers")
def create_consultation_offer(
    cons_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "تقديم السعر مخصص للمحامي المسؤول")

    lawyer = db.query(Lawyer).filter(
        Lawyer.user_id == current_user.id
    ).first()

    if not lawyer:
        raise HTTPException(404, "ملف المحامي غير موجود")

    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    if cons.lawyer_id != lawyer.id:
        raise HTTPException(403, "هذه الاستشارة غير مسندة إليك")

    if cons.status != ConsultationStatus.ACCEPTED:
        raise HTTPException(400, "يجب قبول الاستشارة أولاً قبل تقديم السعر")

    raw_amount = data.get("amount")

    if isinstance(raw_amount, bool) or isinstance(raw_amount, float):
        raise HTTPException(400, "أرسل السعر كنص عشري، مثل 25.500000")

    try:
        amount = Decimal(str(raw_amount))
    except (InvalidOperation, TypeError, ValueError):
        raise HTTPException(400, "قيمة السعر غير صحيحة")

    if not amount.is_finite() or amount <= 0:
        raise HTTPException(400, "يجب أن يكون السعر أكبر من صفر")

    if amount.as_tuple().exponent < -6:
        raise HTTPException(400, "السعر لا يقبل أكثر من 6 خانات عشرية")

    amount_minor = int(amount * 1_000_000)

    if amount_minor > 9_223_372_036_854_775_807:
        raise HTTPException(400, "السعر أكبر من الحد المسموح")

    accepted_offer = db.query(ConsultationOffer).filter(
        ConsultationOffer.consultation_id == cons.id,
        ConsultationOffer.status == "accepted"
    ).first()

    if accepted_offer:
        raise HTTPException(409, "سبق للعميل قبول سعر هذه الاستشارة")

    try:
        db.query(ConsultationOffer).filter(
            ConsultationOffer.consultation_id == cons.id,
            ConsultationOffer.status == "pending"
        ).update(
            {"status": "superseded"},
            synchronize_session=False
        )

        offer = ConsultationOffer(
            consultation_id=cons.id,
            lawyer_id=lawyer.id,
            client_id=cons.client_id,
            amount_minor=amount_minor,
            currency_code="USDT",
            status="pending"
        )

        db.add(offer)
        db.commit()
        db.refresh(offer)

    except Exception:
        db.rollback()
        raise

    return {
        "msg": "تم تقديم عرض السعر بنجاح",
        "offer_id": offer.id,
        "amount": format(amount, "f"),
        "amount_minor": offer.amount_minor,
        "currency_code": "USDT",
        "status": offer.status
    }



@app.post("/consultations/{cons_id}/offers/{offer_id}/decision")
def decide_consultation_offer(
    cons_id: str,
    offer_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.CLIENT:
        raise HTTPException(403, "اتخاذ قرار السعر مخصص للعميل صاحب الاستشارة")

    client = db.query(Client).filter(
        Client.user_id == current_user.id
    ).first()

    if not client:
        raise HTTPException(404, "ملف العميل غير موجود")

    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).with_for_update().first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    if cons.client_id != client.id:
        raise HTTPException(403, "هذه الاستشارة لا تخصك")

    if cons.status != ConsultationStatus.ACCEPTED:
        raise HTTPException(400, "الاستشارة ليست في حالة تسمح باتخاذ قرار السعر")

    decision = data.get("decision")

    if decision not in ("accepted", "rejected"):
        raise HTTPException(400, "القرار يجب أن يكون accepted أو rejected")

    offer = db.query(ConsultationOffer).filter(
        ConsultationOffer.id == offer_id,
        ConsultationOffer.consultation_id == cons.id,
        ConsultationOffer.client_id == client.id
    ).with_for_update().first()

    if not offer:
        raise HTTPException(404, "عرض السعر غير موجود")

    if offer.status != "pending":
        raise HTTPException(409, "هذا العرض لم يعد متاحاً لاتخاذ القرار")

    now = datetime.datetime.now(timezone.utc)

    if offer.expires_at and offer.expires_at <= now:
        offer.status = "expired"
        db.commit()
        raise HTTPException(410, "انتهت صلاحية عرض السعر")

    payment = None

    if decision == "accepted":
        accepted_offer = db.query(ConsultationOffer).filter(
            ConsultationOffer.consultation_id == cons.id,
            ConsultationOffer.status == "accepted"
        ).first()

        if accepted_offer:
            raise HTTPException(409, "سبق قبول عرض آخر لهذه الاستشارة")

        existing_payment = db.query(ConsultationPayment).filter(
            ConsultationPayment.offer_id == offer.id
        ).first()

        if existing_payment:
            raise HTTPException(409, "يوجد سجل دفع لهذا العرض مسبقاً")

        fee_setting = db.query(PlatformSettings).filter(
            PlatformSettings.key == "platform_fee_percentage"
        ).first()

        try:
            fee_percentage = Decimal(
                fee_setting.value if fee_setting else "10"
            )
        except (InvalidOperation, TypeError, ValueError):
            raise HTTPException(500, "إعداد نسبة عمولة المنصة غير صالح")

        if (
            not fee_percentage.is_finite()
            or fee_percentage < 0
            or fee_percentage > 100
            or fee_percentage * 100 !=
               (fee_percentage * 100).to_integral_value()
        ):
            raise HTTPException(
                500,
                "نسبة العمولة يجب أن تكون بين 0 و100 وبحد أقصى منزلتين عشريتين"
            )

        gross = offer.amount_minor

        if not isinstance(gross, int) or gross <= 0:
            raise HTTPException(500, "قيمة العرض المخزنة غير صالحة")

        fee_rate_bps = int(fee_percentage * 100)
        platform_fee = (gross * fee_rate_bps + 5000) // 10000
        lawyer_net = gross - platform_fee

        payment = ConsultationPayment(
            offer_id=offer.id,
            consultation_id=cons.id,
            client_id=client.id,
            lawyer_id=offer.lawyer_id,
            gross_amount_minor=gross,
            fee_rate_bps=fee_rate_bps,
            platform_fee_minor=platform_fee,
            lawyer_net_minor=lawyer_net,
            currency_code="USDT",
            status="awaiting_payment"
        )

        db.add(payment)

        db.query(ConsultationOffer).filter(
            ConsultationOffer.consultation_id == cons.id,
            ConsultationOffer.status == "pending",
            ConsultationOffer.id != offer.id
        ).update(
            {"status": "superseded"},
            synchronize_session=False
        )

    offer.status = decision
    offer.responded_at = now

    try:
        db.commit()
        db.refresh(offer)

        if payment:
            db.refresh(payment)

    except Exception:
        db.rollback()
        raise

    return {
        "msg": "تم قبول عرض السعر" if decision == "accepted" else "تم رفض عرض السعر",
        "offer_id": offer.id,
        "amount_minor": offer.amount_minor,
        "currency_code": offer.currency_code,
        "status": offer.status,
        "payment_status": payment.status if payment else None,
        "payment_id": payment.id if payment else None,
        "platform_fee_minor": payment.platform_fee_minor if payment else None,
        "lawyer_net_minor": payment.lawyer_net_minor if payment else None
    }




@app.post("/consultations/payments/{payment_id}/submit-transaction")
def submit_consultation_payment_transaction(
    payment_id: str,
    data: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    from decimal import Decimal
    from sqlalchemy.exc import IntegrityError
    from services.payment_verifier import (
        verify_usdt_payment,
        VerificationError
    )

    if current_user.role != UserRole.CLIENT:
        raise HTTPException(403, "إرسال معاملة الدفع مخصص للعميل")

    client = db.query(Client).filter(
        Client.user_id == current_user.id
    ).first()

    if not client:
        raise HTTPException(404, "ملف العميل غير موجود")

    payment = db.query(ConsultationPayment).filter(
        ConsultationPayment.id == payment_id,
        ConsultationPayment.client_id == client.id
    ).with_for_update().first()

    if not payment:
        raise HTTPException(404, "سجل الدفع غير موجود")

    if payment.status == "paid":
        return {
            "payment_id": payment.id,
            "status": "paid",
            "message": "تم اعتماد هذا الدفع مسبقاً."
        }

    network = str(data.get("network_code", "")).strip().upper()
    tx_hash = str(data.get("tx_hash", "")).strip().lower()

    if network not in ("BSC", "TRON"):
        raise HTTPException(400, "الشبكة المدعومة هي BSC أو TRON")

    if not re.fullmatch(r"[a-f0-9]{64}", tx_hash):
        raise HTTPException(400, "رقم المعاملة غير صالح")

    network_config = db.query(PaymentNetwork).filter(
        PaymentNetwork.network_code == network.lower(),
        PaymentNetwork.enabled == 1,
        PaymentNetwork.asset_identifier == "USDT"
    ).first()

    if not network_config:
        raise HTTPException(400, "هذه الشبكة غير مفعّلة لاستقبال USDT.")

    if not network_config.chain_id:
        raise HTTPException(400, "Chain ID غير مضبوط لهذه الشبكة.")

    if not network_config.token_contract or not network_config.deposit_address:
        raise HTTPException(400, "إعدادات عقد USDT أو عنوان الاستقبال غير مكتملة.")

    # يجب أن يكون عنوان الاستقبال هو عنوان محفظة المدير الموثّق.
    manager_wallets = (
        db.query(UserWalletAddress)
        .join(User, User.id == UserWalletAddress.user_id)
        .filter(
            User.role == UserRole.ADMIN,
            User.is_active == 1,
            UserWalletAddress.network_code == network,
            UserWalletAddress.chain_id == network_config.chain_id,
            UserWalletAddress.is_active == 1,
            UserWalletAddress.verified_at.isnot(None)
        )
        .all()
    )

    configured_address = network_config.deposit_address.strip()

    if network == "BSC":
        wallet_matches = any(
            w.address.strip().lower() == configured_address.lower()
            for w in manager_wallets
        )
    else:
        wallet_matches = any(
            w.address.strip() == configured_address
            for w in manager_wallets
        )

    if not wallet_matches:
        raise HTTPException(
            409,
            "عنوان استقبال الشبكة لا يطابق عنوان محفظة المدير الموثّق."
        )

    # لا نسمح بتبديل المعاملة بعد تسجيلها قيد التحقق.
    if payment.status == "confirming":
        if (
            payment.network_code != network.lower()
            or payment.tx_hash != tx_hash
        ):
            raise HTTPException(
                409,
                "هناك معاملة أخرى قيد التحقق لهذا الدفع."
            )

    elif payment.status == "awaiting_payment":
        payment.network_code = network.lower()
        payment.chain_id = network_config.chain_id
        payment.tx_hash = tx_hash
        payment.status = "confirming"

        try:
            db.commit()
        except IntegrityError:
            db.rollback()
            raise HTTPException(
                409,
                "رقم المعاملة مستخدم مسبقاً أو تعذر تسجيله."
            )

    else:
        raise HTTPException(
            409,
            "حالة الدفع الحالية لا تسمح بإرسال معاملة."
        )

    # إنهاء أي معاملة قراءة مفتوحة قبل الاتصال بالشبكة.
    db.commit()

    # المبلغ محفوظ بوحدات USDT ذات 6 منازل عشرية.
    amount_usdt = (
        Decimal(payment.gross_amount_minor) / Decimal(1_000_000)
    )

    try:
        verification = verify_usdt_payment(
            network=network.lower(),
            tx_hash=tx_hash,
            recipient=configured_address,
            token_contract=network_config.token_contract,
            amount=amount_usdt,
            confirmations_required=network_config.confirmations_required
        )

    except VerificationError as exc:
        db.rollback()
        return {
            "payment_id": payment_id,
            "status": "confirming",
            "verified": False,
            "message": "لم يكتمل التحقق من المعاملة بعد. بقي الدفع قيد التحقق ويمكن إعادة المحاولة.",
            "verification_detail": str(exc)
        }

    if not verification or not verification.get("verified"):
        db.rollback()
        return {
            "payment_id": payment_id,
            "status": "confirming",
            "verified": False,
            "message": "لم يؤكد مدقق الشبكة وصول المبلغ بعد."
        }

    # بعد نجاح التحقق فقط: نعتمد الدفع ونسجل العمولة ذرياً.
    payment = db.query(ConsultationPayment).filter(
        ConsultationPayment.id == payment_id,
        ConsultationPayment.client_id == client.id
    ).with_for_update().first()

    if not payment:
        db.rollback()
        raise HTTPException(404, "سجل الدفع لم يعد متاحاً.")

    if payment.status == "paid":
        db.rollback()
        return {
            "payment_id": payment_id,
            "status": "paid",
            "message": "تم اعتماد الدفع مسبقاً."
        }

    if (
        payment.status != "confirming"
        or payment.network_code != network.lower()
        or payment.tx_hash != tx_hash
    ):
        db.rollback()
        raise HTTPException(
            409,
            "تغيرت بيانات الدفع أثناء التحقق؛ لم يتم اعتماد العملية."
        )

    existing_fee = db.query(PlatformLedger).filter(
        PlatformLedger.source_type == "consultation_platform_fee",
        PlatformLedger.source_id == payment.id
    ).first()

    if existing_fee:
        db.rollback()
        raise HTTPException(
            409,
            "يوجد قيد عمولة سابق لهذا الدفع؛ يلزم التحقق الإداري من السجل."
        )

    payment.status = "paid"
    payment.confirmations = int(verification.get("confirmations", 0))
    payment.paid_at = datetime.datetime.now(timezone.utc)

    # لا ننشئ قيداً بمبلغ صفر لأن دفتر المنصة يشترط مبلغاً موجباً.
    if payment.platform_fee_minor > 0:
        db.add(PlatformLedger(
            entry_type="consultation_platform_fee",
            direction="credit",
            amount_minor=payment.platform_fee_minor,
            currency_code="USDT",
            source_type="consultation_platform_fee",
            source_id=payment.id,
            network_code=network.lower(),
            tx_hash=tx_hash
        ))

    try:
        db.commit()
    except IntegrityError:
        db.rollback()
        raise HTTPException(
            409,
            "تعذر اعتماد الدفع بسبب تعارض في سجل العمولة أو المعاملة."
        )
    except Exception:
        db.rollback()
        raise

    return {
        "payment_id": payment.id,
        "status": "paid",
        "verified": True,
        "network": network,
        "tx_hash": tx_hash,
        "confirmations": payment.confirmations,
        "gross_amount_minor": payment.gross_amount_minor,
        "platform_fee_minor": payment.platform_fee_minor,
        "lawyer_net_minor": payment.lawyer_net_minor,
        "message": "تم التحقق من وصول USDT واعتماد الدفع وتسجيل عمولة المنصة."
    }


def verify_consultation_participant(cons, current_user, db):
    client = db.query(Client).filter(Client.id == cons.client_id).first()
    lawyer = db.query(Lawyer).filter(Lawyer.id == cons.lawyer_id).first()

    if not client or not lawyer:
        raise HTTPException(404, "بيانات أطراف الاستشارة غير مكتملة")

    if current_user.id not in (client.user_id, lawyer.user_id):
        raise HTTPException(403, "غير مصرح لك بالوصول إلى هذه الاستشارة")


def verify_consultation_messaging_access(cons, current_user, db):
    verify_consultation_participant(cons, current_user, db)

    if cons.status != ConsultationStatus.ACCEPTED:
        raise HTTPException(403, "المراسلة متاحة بعد قبول الاستشارة فقط")

    paid_payment = (
        db.query(ConsultationPayment)
        .join(
            ConsultationOffer,
            ConsultationOffer.id == ConsultationPayment.offer_id
        )
        .filter(
            ConsultationPayment.consultation_id == cons.id,
            ConsultationPayment.client_id == cons.client_id,
            ConsultationPayment.lawyer_id == cons.lawyer_id,
            ConsultationPayment.status == "paid",
            ConsultationOffer.consultation_id == cons.id,
            ConsultationOffer.client_id == cons.client_id,
            ConsultationOffer.lawyer_id == cons.lawyer_id,
            ConsultationOffer.status == "accepted"
        )
        .first()
    )

    if not paid_payment:
        raise HTTPException(403, "يجب إتمام الدفع والتحقق منه قبل فتح المراسلة")


@app.get("/consultations/{cons_id}/offers")
def get_consultation_offers(
    cons_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_participant(cons, current_user, db)

    offers = db.query(ConsultationOffer).filter(
        ConsultationOffer.consultation_id == cons.id
    ).order_by(
        ConsultationOffer.created_at.asc()
    ).all()

    return [
        {
            "offer_id": offer.id,
            "amount": format(
                Decimal(offer.amount_minor) / Decimal(1_000_000),
                ".6f"
            ),
            "amount_minor": offer.amount_minor,
            "currency_code": offer.currency_code,
            "status": offer.status,
            "created_at": offer.created_at.isoformat() if offer.created_at else None,
            "responded_at": offer.responded_at.isoformat() if offer.responded_at else None,
            "expires_at": offer.expires_at.isoformat() if offer.expires_at else None
        }
        for offer in offers
    ]


@app.post("/consultations/{cons_id}/messages")
def send_message(
    cons_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    content = str(data.get("content", "")).strip()
    if not content:
        raise HTTPException(400, "محتوى الرسالة مطلوب")

    msg = Message(
        consultation_id=cons_id,
        sender_id=current_user.id,
        content=content
    )

    db.add(msg)
    db.commit()
    db.refresh(msg)

    return {"msg": "تم إرسال الرسالة", "message_id": msg.id}


@app.get("/consultations/{cons_id}/messages")
def get_messages(
    cons_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    msgs = db.query(Message).filter(
        Message.consultation_id == cons_id
    ).order_by(Message.created_at).all()

    return [
        {
            "id": m.id,
            "sender_id": m.sender_id,
            "content": m.content,
            "created_at": m.created_at,
            "attachments": attachments_for_message(db, m.id, consultation=True)
        }
        for m in msgs
    ]


@app.post("/consultations/{cons_id}/room")
def create_meeting_room(cons_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    cons = db.query(Consultation).filter(Consultation.id == cons_id).first()
    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    room_name = f"legalnet-{cons_id}-{uuid.uuid4().hex[:8]}"
    cons.room_name = room_name
    db.commit()
    return {"room_name": room_name, "url": f"https://meet.jit.si/{room_name}"}

@app.get("/consultations/{cons_id}/room")
def get_meeting_room(
    cons_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    if not cons.room_name:
        raise HTTPException(404, "لم يتم إنشاء غرفة بعد")

    return {
        "room_name": cons.room_name,
        "url": f"https://meet.jit.si/{cons.room_name}"
    }


@app.post("/consultations/{cons_id}/files")
async def upload_consultation_file(
    cons_id: str,
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_participant(cons, current_user, db)

    max_size = 10 * 1024 * 1024
    content = await file.read(max_size + 1)

    if not content:
        raise HTTPException(400, "الملف فارغ")

    if len(content) > max_size:
        raise HTTPException(413, "حجم الملف يتجاوز 10 ميغابايت")

    detected_format = None
    extension = None

    if content.startswith(b"%PDF-"):
        if not has_pdf_markers(content):
            raise HTTPException(400, "ملف PDF لا يحتوي على مؤشرات الصيغة الأساسية")

        detected_format = "PDF"
        extension = "pdf"
    else:
        try:
            image = Image.open(BytesIO(content))
            image.verify()

            if image.format == "JPEG":
                detected_format = "JPEG"
                extension = "jpg"
            elif image.format == "PNG":
                detected_format = "PNG"
                extension = "png"

        except Exception:
            pass

    if not detected_format:
        raise HTTPException(
            400,
            "نوع الملف غير مدعوم أو أن محتواه غير صالح"
        )

    filename = f"consultation_{uuid.uuid4().hex}.{extension}"
    file_path = os.path.join("uploads", filename)

    original_name = os.path.basename(
        (file.filename or "file").replace("\\", "/")
    )[:255]

    try:
        with open(file_path, "xb") as output:
            output.write(content)

        cf = ConsultationFile(
            consultation_id=cons_id,
            file_name=original_name,
            file_path=file_path
        )

        db.add(cf)
        db.commit()
        db.refresh(cf)

        return {
            "msg": "تم رفع الملف بنجاح",
            "file_id": cf.id
        }

    except Exception:
        db.rollback()

        if os.path.exists(file_path):
            os.remove(file_path)

        raise HTTPException(500, "تعذر حفظ الملف")

    finally:
        await file.close()


@app.get("/consultations/{cons_id}/files/{file_id}/download")
def download_consultation_file(
    cons_id: str,
    file_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_participant(cons, current_user, db)

    file_record = db.query(ConsultationFile).filter(
        ConsultationFile.id == file_id,
        ConsultationFile.consultation_id == cons_id
    ).first()

    if not file_record:
        raise HTTPException(404, "الملف غير موجود")

    uploads_root = os.path.realpath("uploads")
    file_path = os.path.realpath(file_record.file_path)

    try:
        if os.path.commonpath([uploads_root, file_path]) != uploads_root:
            raise HTTPException(403, "مسار الملف غير مسموح")
    except ValueError:
        raise HTTPException(403, "مسار الملف غير مسموح")

    if not os.path.isfile(file_path):
        raise HTTPException(404, "ملف التنزيل غير موجود على الخادم")

    return FileResponse(
        file_path,
        filename=os.path.basename(file_record.file_name)
    )


@app.get("/consultations/{cons_id}/files")
def get_consultation_files(
    cons_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_participant(cons, current_user, db)

    files = db.query(ConsultationFile).filter(
        ConsultationFile.consultation_id == cons_id
    ).all()

    return [
        {
            "id": f.id,
            "file_name": f.file_name,
            "download_url": f"/consultations/{cons_id}/files/{f.id}/download",
            "uploaded_at": f.uploaded_at
        }
        for f in files
    ]


@app.get("/consultations/client/{client_id}")
def get_client_consultations(client_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.CLIENT or current_user.id != client_id:
        raise HTTPException(403, "غير مصرح")

    client = db.query(Client).filter(Client.user_id == current_user.id).first()
    if not client:
        raise HTTPException(404, "ملف العميل غير موجود")

    cons = db.query(Consultation).filter(
        Consultation.client_id == client.id
    ).all()

    return [
        {
            "id": c.id,
            "subject": c.subject,
            "status": c.status,
            "lawyer_name": (
                db.query(User).join(Lawyer)
                .filter(Lawyer.id == c.lawyer_id)
                .first().full_name
                if c.lawyer_id else None
            )
        }
        for c in cons
    ]

@app.get("/consultations/lawyer/{lawyer_id}")
def get_lawyer_consultations(lawyer_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    lawyer = db.query(Lawyer).filter(Lawyer.user_id == lawyer_id).first()
    if not lawyer: raise HTTPException(404, "المحامي غير موجود")
    if current_user.id != lawyer_id: raise HTTPException(403, "غير مصرح")
    cons = db.query(Consultation).filter(Consultation.lawyer_id == lawyer.id).all()
    return [{"id": c.id, "subject": c.subject, "status": c.status, "client_name": db.query(User).join(Client).filter(Client.id == c.client_id).first().full_name if c.client_id else None} for c in cons]

# ============================================================
# 14. المتدربين
# ============================================================
@app.post("/trainee/request")
def request_training(
    data: dict,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    if current_user.role != UserRole.TRAINEE:
        raise HTTPException(403, "هذه العملية مخصصة للمتدربين فقط")

    trainee = db.query(Trainee).filter(
        Trainee.user_id == current_user.id
    ).first()

    if not trainee:
        raise HTTPException(404, "ملف المتدرب غير موجود")

    if trainee.training_status in (
        TrainingStatus.PENDING,
        TrainingStatus.ACTIVE,
        TrainingStatus.COMPLETED
    ) and trainee.supervisor_id:
        raise HTTPException(
            409,
            "لا يمكن تقديم طلب تدريب جديد قبل انتهاء الطلب الحالي أو رفضه"
        )

    if trainee.training_status == TrainingStatus.REJECTED:
        previous_assignments = db.query(TrainingAssignment).filter(
            TrainingAssignment.trainee_id == trainee.id
        ).count()

        if previous_assignments:
            raise HTTPException(
                409,
                "يوجد سجل مهام تدريبية سابق؛ لا يمكن تغيير المشرف مع وجود هذه المهام"
            )

    lawyer_id = data.get("lawyer_id")
    if not lawyer_id:
        raise HTTPException(400, "يرجى اختيار المحامي المشرف")

    lawyer = db.query(Lawyer).filter(
        Lawyer.id == lawyer_id
    ).first()

    if not lawyer:
        raise HTTPException(404, "المحامي غير موجود")

    lawyer_user = db.query(User).filter(
        User.id == lawyer.user_id
    ).first()

    if (
        not lawyer_user
        or lawyer_user.role != UserRole.LAWYER
        or not lawyer_user.is_active
    ):
        raise HTTPException(400, "حساب المحامي غير صالح أو غير نشط")

    trainee.supervisor_id = lawyer.id
    trainee.training_status = TrainingStatus.PENDING
    db.commit()

    return {"msg": "تم إرسال طلب التدريب", "status": "pending"}

@app.put("/trainee/{trainee_id}/status")
def update_trainee_status(
    trainee_id: str,
    status: TrainingStatus,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    trainee = db.query(Trainee).filter(
        Trainee.id == trainee_id
    ).first()

    if not trainee:
        raise HTTPException(404, "المتدرب غير موجود")

    if current_user.role == UserRole.ADMIN:
        pass
    elif current_user.role == UserRole.LAWYER:
        lawyer = db.query(Lawyer).filter(
            Lawyer.user_id == current_user.id
        ).first()

        if not lawyer or trainee.supervisor_id != lawyer.id:
            raise HTTPException(403, "غير مصرح لك بتعديل حالة هذا المتدرب")
    else:
        raise HTTPException(403, "غير مصرح لك بتعديل حالة التدريب")

    allowed_transitions = {
        TrainingStatus.PENDING: {
            TrainingStatus.ACTIVE,
            TrainingStatus.REJECTED
        },
        TrainingStatus.ACTIVE: {
            TrainingStatus.COMPLETED
        }
    }

    allowed = allowed_transitions.get(trainee.training_status, set())

    if status not in allowed:
        raise HTTPException(
            409,
            "انتقال حالة التدريب غير مسموح. التدريب المكتمل أو المرفوض لا يمكن تغييره مباشرة."
        )

    final_evaluation = None

    if status == TrainingStatus.COMPLETED:
        if not trainee.supervisor_id:
            raise HTTPException(400, "لا يوجد محامٍ مشرف مرتبط بهذا التدريب")

        supervisor = db.query(Lawyer).filter(
            Lawyer.id == trainee.supervisor_id
        ).first()

        if not supervisor:
            raise HTTPException(400, "المحامي المشرف غير موجود")

        assignments = db.query(TrainingAssignment).filter(
            TrainingAssignment.trainee_id == trainee.id
        ).all()

        if not assignments:
            raise HTTPException(400, "لا يمكن إكمال التدريب دون مهام تدريبية")

        ratings = []

        for assignment in assignments:
            if assignment.status != "accepted":
                raise HTTPException(
                    400,
                    "لا يمكن إكمال التدريب قبل قبول جميع المهام والتسليمات"
                )

            task = db.query(TrainingTask).filter(
                TrainingTask.id == assignment.task_id
            ).first()

            if not task or task.lawyer_id != trainee.supervisor_id:
                raise HTTPException(
                    400,
                    "يوجد تكليف غير مرتبط بالمحامي المشرف الحالي"
                )

            latest_submission = db.query(TrainingSubmission).filter(
                TrainingSubmission.assignment_id == assignment.id
            ).order_by(
                TrainingSubmission.version.desc()
            ).first()

            if not latest_submission:
                raise HTTPException(400, "يوجد تكليف مقبول دون تسليم محفوظ")

            review = db.query(TrainingReview).filter(
                TrainingReview.submission_id == latest_submission.id
            ).order_by(
                TrainingReview.created_at.desc()
            ).first()

            if (
                not review
                or review.decision != "accepted"
                or review.reviewer_id != supervisor.user_id
                or review.rating is None
            ):
                raise HTTPException(
                    400,
                    "يجب قبول آخر تسليم وتقييمه من المحامي المشرف لكل مهمة"
                )

            ratings.append(review.rating)

        final_evaluation = int(round(sum(ratings) / len(ratings)))

    trainee.training_status = status

    if status == TrainingStatus.ACTIVE:
        trainee.started_at = datetime.datetime.now(timezone.utc)
        trainee.completed_at = None
        trainee.evaluation = None

    elif status == TrainingStatus.COMPLETED:
        trainee.completed_at = datetime.datetime.now(timezone.utc)
        trainee.evaluation = final_evaluation

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر تحديث حالة التدريب")

    return {
        "msg": f"تم تحديث حالة المتدرب إلى {status.value}",
        "training_status": status.value,
        "evaluation": trainee.evaluation
    }


@app.get("/trainee/promotion/status")
def trainee_promotion_status(current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.TRAINEE:
        raise HTTPException(403, "هذه الخدمة مخصصة للمتدربين")

    trainee = db.query(Trainee).filter(
        Trainee.user_id == current_user.id
    ).first()

    if not trainee:
        raise HTTPException(404, "ملف المتدرب غير موجود")

    card = db.query(UserDocument).filter(
        UserDocument.user_id == current_user.id,
        UserDocument.doc_type == DocumentType.BAR_CARD
    ).order_by(
        UserDocument.uploaded_at.desc(),
        UserDocument.id.desc()
    ).first()

    card_status = card.is_approved if card else None

    return {
        "training_status": trainee.training_status.value,
        "training_evaluation": trainee.evaluation,
        "training_completed_at": (
            trainee.completed_at.isoformat()
            if trainee.completed_at else None
        ),
        "can_upload_bar_card": (
            trainee.training_status == TrainingStatus.COMPLETED
            and (card is None or card_status == -1)
        ),
        "bar_card_status": card_status,
        "bar_card_rejection_reason": card.rejection_reason if card else None,
        "bar_card_uploaded_at": card.uploaded_at.isoformat() if card and card.uploaded_at else None,
        "is_promoted": current_user.role == UserRole.LAWYER
    }


@app.get("/trainee/status/{trainee_user_id}")
def get_trainee_status(trainee_user_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    if current_user.role != UserRole.TRAINEE:
        raise HTTPException(403, "هذه البيانات مخصصة للمتدربين فقط")
    if current_user.id != trainee_user_id: raise HTTPException(403, "غير مصرح")
    trainee = db.query(Trainee).filter(Trainee.user_id == trainee_user_id).first()
    if not trainee: raise HTTPException(404, "المتدرب غير موجود")
    supervisor_name = None
    if trainee.supervisor_id:
        sup = db.query(Lawyer).filter(Lawyer.id == trainee.supervisor_id).first()
        if sup: supervisor_name = db.query(User).filter(User.id == sup.user_id).first().full_name
    return {"status": trainee.training_status, "supervisor_name": supervisor_name, "evaluation": trainee.evaluation}

@app.get("/trainees/lawyer/{lawyer_id}")
def get_lawyer_trainees(lawyer_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    lawyer = db.query(Lawyer).filter(Lawyer.user_id == lawyer_id).first()
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه العملية مخصصة للمحامين فقط")
    if not lawyer: raise HTTPException(404, "المحامي غير موجود")
    if current_user.id != lawyer_id: raise HTTPException(403, "غير مصرح")
    trainees = db.query(Trainee).filter(Trainee.supervisor_id == lawyer.id).all()
    return [{"id": t.id, "name": db.query(User).filter(User.id == t.user_id).first().full_name, "status": t.training_status} for t in trainees]

# ============================================================


# ============================================================
# 15. نظام المهام التدريبية
# ============================================================

def training_lawyer_for_user(db, user):
    if user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")

    lawyer = db.query(Lawyer).filter(
        Lawyer.user_id == user.id
    ).first()

    if not lawyer:
        raise HTTPException(404, "ملف المحامي غير موجود")

    return lawyer


def training_task_payload(db, task, assignment=None):
    result = {
        "id": task.id,
        "title": task.title,
        "description": task.description,
        "due_at": task.due_at.isoformat() if task.due_at else None,
        "status": task.status,
        "created_at": task.created_at.isoformat() if task.created_at else None,
    }

    if assignment:
        trainee = db.query(Trainee).filter(
            Trainee.id == assignment.trainee_id
        ).first()

        trainee_user = db.query(User).filter(
            User.id == trainee.user_id
        ).first() if trainee else None

        submissions = db.query(TrainingSubmission).filter(
            TrainingSubmission.assignment_id == assignment.id
        ).order_by(TrainingSubmission.version.asc()).all()

        result["assignment"] = {
            "id": assignment.id,
            "trainee_id": assignment.trainee_id,
            "trainee_name": trainee_user.full_name if trainee_user else None,
            "status": assignment.status,
            "assigned_at": assignment.assigned_at.isoformat() if assignment.assigned_at else None,
            "completed_at": assignment.completed_at.isoformat() if assignment.completed_at else None,
        }

        result["submissions"] = []

        for sub in submissions:
            reviews = db.query(TrainingReview).filter(
                TrainingReview.submission_id == sub.id
            ).order_by(TrainingReview.created_at.asc()).all()

            result["submissions"].append({
                "id": sub.id,
                "content": sub.content,
                "file_name": sub.file_name,
                "version": sub.version,
                "created_at": sub.created_at.isoformat() if sub.created_at else None,
                "reviews": [
                    {
                        "decision": review.decision,
                        "feedback": review.feedback,
                        "rating": review.rating,
                        "created_at": review.created_at.isoformat() if review.created_at else None,
                    }
                    for review in reviews
                ]
            })

    return result


@app.post("/training/tasks")
def create_training_task(
    data: dict,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    lawyer = training_lawyer_for_user(db, current_user)

    title = str(data.get("title", "")).strip()
    description = str(data.get("description", "")).strip()
    trainee_ids = data.get("trainee_ids")

    if not title or len(title) > 200:
        raise HTTPException(400, "عنوان المهمة مطلوب وبحد أقصى 200 حرف")

    if not description:
        raise HTTPException(400, "وصف المهمة مطلوب")

    if not isinstance(trainee_ids, list) or not trainee_ids:
        raise HTTPException(400, "يجب تحديد متدرب واحد على الأقل")

    if (
        len(trainee_ids) > 100
        or any(not isinstance(item, str) or not item.strip() for item in trainee_ids)
        or len(set(trainee_ids)) != len(trainee_ids)
    ):
        raise HTTPException(400, "قائمة المتدربين غير صالحة أو تحتوي تكراراً")

    due_at = None
    if data.get("due_at"):
        try:
            due_at = datetime.datetime.fromisoformat(
                str(data["due_at"]).replace("Z", "+00:00")
            )
            if due_at.tzinfo:
                due_at = due_at.astimezone(timezone.utc).replace(tzinfo=None)
        except (ValueError, TypeError):
            raise HTTPException(400, "موعد التسليم غير صالح")

    trainees = db.query(Trainee).filter(
        Trainee.id.in_(trainee_ids)
    ).all()

    if len(trainees) != len(trainee_ids):
        raise HTTPException(400, "أحد المتدربين المحددين غير موجود")

    for trainee in trainees:
        if (
            trainee.supervisor_id != lawyer.id
            or trainee.training_status != TrainingStatus.ACTIVE
        ):
            raise HTTPException(
                403,
                "يمكن تكليف المتدربين النشطين التابعين لإشرافك فقط"
            )

    try:
        task = TrainingTask(
            lawyer_id=lawyer.id,
            title=title,
            description=description,
            due_at=due_at
        )
        db.add(task)
        db.flush()

        for trainee in trainees:
            db.add(TrainingAssignment(
                task_id=task.id,
                trainee_id=trainee.id
            ))

        db.commit()
        db.refresh(task)

        return {
            "msg": "تم إنشاء المهمة وتكليف المتدربين",
            "task_id": task.id,
            "assigned_count": len(trainees)
        }

    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر إنشاء المهمة")


@app.get("/training/tasks")
def get_training_tasks(
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    if current_user.role == UserRole.LAWYER:
        lawyer = training_lawyer_for_user(db, current_user)

        tasks = db.query(TrainingTask).filter(
            TrainingTask.lawyer_id == lawyer.id
        ).order_by(TrainingTask.created_at.desc()).all()

        result = []

        for task in tasks:
            assignments = db.query(TrainingAssignment).filter(
                TrainingAssignment.task_id == task.id
            ).all()

            result.append({
                **training_task_payload(db, task),
                "assignments": [
                    training_task_payload(db, task, assignment)
                    for assignment in assignments
                ]
            })

        return result

    if current_user.role == UserRole.TRAINEE:
        trainee = db.query(Trainee).filter(
            Trainee.user_id == current_user.id
        ).first()

        if not trainee:
            raise HTTPException(404, "ملف المتدرب غير موجود")

        assignments = db.query(TrainingAssignment).filter(
            TrainingAssignment.trainee_id == trainee.id
        ).order_by(TrainingAssignment.assigned_at.desc()).all()

        result = []

        for assignment in assignments:
            task = db.query(TrainingTask).filter(
                TrainingTask.id == assignment.task_id,
                TrainingTask.status == "active"
            ).first()

            if task:
                result.append(training_task_payload(db, task, assignment))

        return result

    raise HTTPException(403, "هذه الخدمة مخصصة للمحامين والمتدربين")


@app.get("/training/history")
def get_training_history(
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامي")

    trainee = db.query(Trainee).filter(
        Trainee.user_id == current_user.id
    ).first()

    if not trainee or trainee.training_status != TrainingStatus.COMPLETED:
        return {
            "has_history": False,
            "message": "لا يوجد سجل تدريب مكتمل لهذا الحساب",
            "assignments": []
        }

    supervisor = db.query(Lawyer).filter(
        Lawyer.id == trainee.supervisor_id
    ).first() if trainee.supervisor_id else None

    supervisor_user = db.query(User).filter(
        User.id == supervisor.user_id
    ).first() if supervisor else None

    assignments = db.query(TrainingAssignment).filter(
        TrainingAssignment.trainee_id == trainee.id
    ).order_by(TrainingAssignment.assigned_at.asc()).all()

    history_items = []

    for assignment in assignments:
        task = db.query(TrainingTask).filter(
            TrainingTask.id == assignment.task_id
        ).first()

        if task:
            history_items.append(
                training_task_payload(db, task, assignment)
            )

    return {
        "has_history": True,
        "training_status": trainee.training_status.value,
        "started_at": trainee.started_at.isoformat() if trainee.started_at else None,
        "completed_at": trainee.completed_at.isoformat() if trainee.completed_at else None,
        "evaluation": trainee.evaluation,
        "supervisor": {
            "id": supervisor.id,
            "name": supervisor_user.full_name if supervisor_user else None,
            "city": supervisor.city,
            "country": supervisor.country,
            "specialties": supervisor.specialties,
            "has_profile_image": bool(supervisor.profile_image),
            "image_url": f"/lawyers/{supervisor.id}/profile/image",
            "profile_url": f"/lawyers/{supervisor.id}/profile"
        } if supervisor else None,
        "assignments": history_items
    }


@app.post("/training/assignments/{assignment_id}/submissions")
async def submit_training_assignment(
    assignment_id: str,
    content: Optional[str] = Form(None),
    file: Optional[UploadFile] = File(None),
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    if current_user.role != UserRole.TRAINEE:
        raise HTTPException(403, "التسليم مخصص للمتدربين فقط")

    trainee = db.query(Trainee).filter(
        Trainee.user_id == current_user.id
    ).first()

    if not trainee:
        raise HTTPException(404, "ملف المتدرب غير موجود")

    assignment = db.query(TrainingAssignment).filter(
        TrainingAssignment.id == assignment_id,
        TrainingAssignment.trainee_id == trainee.id
    ).first()

    if not assignment:
        raise HTTPException(404, "التكليف غير موجود")

    if assignment.status not in (
        "assigned", "in_progress", "revision_requested"
    ):
        raise HTTPException(400, "لا يمكن إعادة تسليم هذه المهمة")

    content = (content or "").strip()

    if not content and not file:
        raise HTTPException(400, "أرفق ملفاً أو اكتب محتوى التسليم")

    if len(content) > 50000:
        raise HTTPException(400, "محتوى التسليم طويل جداً")

    file_path = None
    original_name = None

    if file:
        max_size = 5 * 1024 * 1024
        raw = await file.read(max_size + 1)

        if not raw:
            raise HTTPException(400, "الملف فارغ")

        if len(raw) > max_size:
            raise HTTPException(413, "حجم الملف يتجاوز 5 ميغابايت")

        extension = None

        if raw.startswith(b"%PDF-"):
            if not has_pdf_markers(raw):
                raise HTTPException(400, "ملف PDF لا يحتوي على مؤشرات الصيغة الأساسية")
            extension = "pdf"
        else:
            try:
                image = Image.open(BytesIO(raw))
                image.verify()

                if image.format == "JPEG":
                    extension = "jpg"
                elif image.format == "PNG":
                    extension = "png"
            except Exception:
                pass

        if not extension:
            raise HTTPException(400, "يسمح فقط بملفات PDF وJPEG وPNG الصالحة")

        original_name = os.path.basename(
            (file.filename or "submission").replace("\\", "/")
        )[:255]

        stored_name = f"training_{uuid.uuid4().hex}.{extension}"
        file_path = os.path.join("uploads", stored_name)

        try:
            with open(file_path, "xb") as output:
                output.write(raw)
            os.chmod(file_path, 0o600)
        except Exception:
            if os.path.exists(file_path):
                os.remove(file_path)
            raise HTTPException(500, "تعذر حفظ الملف")

    try:
        previous = db.query(func.max(TrainingSubmission.version)).filter(
            TrainingSubmission.assignment_id == assignment.id
        ).scalar()

        version = (previous or 0) + 1

        submission = TrainingSubmission(
            assignment_id=assignment.id,
            content=content or None,
            file_name=original_name,
            file_path=file_path,
            version=version
        )

        db.add(submission)
        assignment.status = "submitted"
        assignment.completed_at = None
        db.commit()
        db.refresh(submission)

        return {
            "msg": "تم تسليم المهمة بنجاح",
            "submission_id": submission.id,
            "version": submission.version
        }

    except Exception:
        db.rollback()
        if file_path and os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(500, "تعذر تسجيل التسليم")

    finally:
        if file:
            await file.close()


@app.post("/training/submissions/{submission_id}/review")
def review_training_submission(
    submission_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    lawyer = training_lawyer_for_user(db, current_user)

    submission = db.query(TrainingSubmission).filter(
        TrainingSubmission.id == submission_id
    ).first()

    if not submission:
        raise HTTPException(404, "التسليم غير موجود")

    assignment = db.query(TrainingAssignment).filter(
        TrainingAssignment.id == submission.assignment_id
    ).first()

    task = db.query(TrainingTask).filter(
        TrainingTask.id == assignment.task_id
    ).first() if assignment else None

    if not task or task.lawyer_id != lawyer.id:
        raise HTTPException(403, "لا تملك صلاحية مراجعة هذا التسليم")

    if assignment.status != "submitted":
        raise HTTPException(400, "لا يمكن مراجعة المهمة قبل تسليم نسخة جديدة")

    latest_submission = db.query(TrainingSubmission).filter(
        TrainingSubmission.assignment_id == assignment.id
    ).order_by(TrainingSubmission.version.desc()).first()

    if not latest_submission or latest_submission.id != submission.id:
        raise HTTPException(400, "لا يمكن مراجعة نسخة قديمة من التسليم")

    existing_review = db.query(TrainingReview).filter(
        TrainingReview.submission_id == submission.id
    ).first()

    if existing_review:
        raise HTTPException(400, "تمت مراجعة هذه النسخة مسبقاً")

    decision = data.get("decision")
    if decision not in ("accepted", "revision_requested"):
        raise HTTPException(400, "قرار المراجعة غير صالح")

    feedback = str(data.get("feedback") or "").strip()

    if decision == "revision_requested" and not feedback:
        raise HTTPException(400, "الملاحظات مطلوبة عند طلب التعديل")

    rating = data.get("rating")
    if rating is not None:
        if isinstance(rating, bool) or not isinstance(rating, int) or not 1 <= rating <= 5:
            raise HTTPException(400, "التقييم يجب أن يكون رقماً من 1 إلى 5")

    try:
        review = TrainingReview(
            submission_id=submission.id,
            reviewer_id=current_user.id,
            decision=decision,
            feedback=feedback or None,
            rating=rating
        )

        db.add(review)
        assignment.status = decision

        if decision == "accepted":
            assignment.completed_at = datetime.datetime.now(timezone.utc)
        else:
            assignment.completed_at = None

        db.commit()

        return {"msg": "تم حفظ المراجعة", "decision": decision}

    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر حفظ المراجعة")


@app.get("/training/submissions/{submission_id}/download")
def download_training_submission(
    submission_id: str,
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    submission = db.query(TrainingSubmission).filter(
        TrainingSubmission.id == submission_id
    ).first()

    if not submission or not submission.file_path:
        raise HTTPException(404, "ملف التسليم غير موجود")

    assignment = db.query(TrainingAssignment).filter(
        TrainingAssignment.id == submission.assignment_id
    ).first()

    if not assignment:
        raise HTTPException(404, "التكليف غير موجود")

    trainee = db.query(Trainee).filter(
        Trainee.id == assignment.trainee_id
    ).first()

    allowed = False

    if current_user.role == UserRole.TRAINEE:
        allowed = bool(trainee and trainee.user_id == current_user.id)

    elif current_user.role == UserRole.LAWYER:
        lawyer = db.query(Lawyer).filter(
            Lawyer.user_id == current_user.id
        ).first()

        task = db.query(TrainingTask).filter(
            TrainingTask.id == assignment.task_id
        ).first()

        is_supervisor = bool(
            lawyer and task and task.lawyer_id == lawyer.id
        )
        is_own_completed_history = bool(
            trainee
            and trainee.user_id == current_user.id
            and trainee.training_status == TrainingStatus.COMPLETED
        )
        allowed = is_supervisor or is_own_completed_history

    elif current_user.role == UserRole.ADMIN:
        allowed = True

    if not allowed:
        raise HTTPException(403, "غير مصرح بتنزيل هذا الملف")

    uploads_root = os.path.realpath("uploads")
    file_path = os.path.realpath(submission.file_path)

    try:
        if os.path.commonpath([uploads_root, file_path]) != uploads_root:
            raise HTTPException(403, "مسار الملف غير مسموح")
    except ValueError:
        raise HTTPException(403, "مسار الملف غير مسموح")

    if not os.path.isfile(file_path):
        raise HTTPException(404, "الملف غير موجود على الخادم")

    return FileResponse(
        file_path,
        filename=os.path.basename(submission.file_name or file_path)
    )




# ============================================================
# مراسلات التدريب والدعم الإداري
# ============================================================

def ensure_training_conversation(trainee, db):
    if (
        not trainee
        or not trainee.supervisor_id
        or trainee.training_status not in (
            TrainingStatus.ACTIVE,
            TrainingStatus.COMPLETED
        )
    ):
        return None

    conversation = db.query(LegalConversation).filter(
        LegalConversation.conversation_type == "training",
        LegalConversation.trainee_id == trainee.id,
        LegalConversation.lawyer_id == trainee.supervisor_id
    ).first()

    if not conversation:
        conversation = LegalConversation(
            conversation_type="training",
            trainee_id=trainee.id,
            lawyer_id=trainee.supervisor_id,
            status="open"
        )
        db.add(conversation)
        db.commit()
        db.refresh(conversation)

    return conversation


def get_legal_conversation_access(conversation, current_user, db):
    if conversation.conversation_type == "friendship":
        if current_user.role != UserRole.LAWYER:
            raise HTTPException(
                403, "محادثات الأصدقاء متاحة للمحامين فقط"
            )

        first_id = conversation.user_id
        second_id = conversation.friend_user_id

        if not first_id or not second_id or first_id == second_id:
            raise HTTPException(
                403, "بيانات محادثة الصداقة غير صالحة"
            )

        if current_user.id not in (first_id, second_id):
            raise HTTPException(403, "هذه ليست محادثتك")

        participants = db.query(User).filter(
            User.id.in_([first_id, second_id])
        ).all()

        if (
            len(participants) != 2
            or any(user.role != UserRole.LAWYER for user in participants)
            or any(not user.is_active for user in participants)
        ):
            raise HTTPException(
                403, "أحد طرفي المحادثة لم يعد حسابه مؤهلاً"
            )

        friendship = db.query(LawyerFriendship).filter(
            LawyerFriendship.status == "accepted",
            (
                (LawyerFriendship.requester_id == first_id)
                & (LawyerFriendship.addressee_id == second_id)
            ) | (
                (LawyerFriendship.requester_id == second_id)
                & (LawyerFriendship.addressee_id == first_id)
            )
        ).first()

        if not friendship:
            raise HTTPException(
                403, "هذه المحادثة متاحة للأصدقاء فقط"
            )

        if getattr(friendship, "deletion_status", "none") == "pending":
            raise HTTPException(403, "محادثة الصداقة قيد الحذف")

        return

    if conversation.conversation_type == "support":
        if current_user.role == UserRole.ADMIN:
            return

        if conversation.user_id != current_user.id:
            raise HTTPException(
                403, "غير مصرح لك بالوصول إلى محادثة الدعم"
            )
        return

    if conversation.conversation_type == "training":
        trainee = db.query(Trainee).filter(
            Trainee.id == conversation.trainee_id
        ).first()

        lawyer = db.query(Lawyer).filter(
            Lawyer.id == conversation.lawyer_id
        ).first()

        if not trainee or not lawyer:
            raise HTTPException(
                404, "أطراف محادثة التدريب غير مكتملة"
            )

        if (
            trainee.supervisor_id != lawyer.id
            or trainee.training_status not in (
                TrainingStatus.ACTIVE,
                TrainingStatus.COMPLETED
            )
        ):
            raise HTTPException(
                403, "محادثة التدريب غير متاحة حالياً"
            )

        if current_user.role == UserRole.TRAINEE:
            if trainee.user_id != current_user.id:
                raise HTTPException(403, "هذه ليست محادثتك")
            return

        if current_user.role == UserRole.LAWYER:
            if lawyer.user_id != current_user.id:
                raise HTTPException(403, "هذه ليست محادثتك")
            return

        raise HTTPException(
            403, "هذا النوع من المحادثات غير متاح لهذا الحساب"
        )

    raise HTTPException(400, "نوع المحادثة غير صالح")


def legal_conversation_payload(conversation, db, current_user=None):
    peer_user_id = None

    if conversation.conversation_type == "friendship":
        if current_user and current_user.id == conversation.user_id:
            peer_user_id = conversation.friend_user_id
        elif current_user and current_user.id == conversation.friend_user_id:
            peer_user_id = conversation.user_id
        else:
            peer_user_id = conversation.friend_user_id

        peer = db.query(User).filter(
            User.id == peer_user_id
        ).first()

        title = f"محادثة مع {peer.full_name if peer else 'محامٍ'}"

    elif conversation.conversation_type == "training":
        trainee = db.query(Trainee).filter(
            Trainee.id == conversation.trainee_id
        ).first()

        lawyer = db.query(Lawyer).filter(
            Lawyer.id == conversation.lawyer_id
        ).first()

        trainee_user = db.query(User).filter(
            User.id == trainee.user_id
        ).first() if trainee else None

        lawyer_user = db.query(User).filter(
            User.id == lawyer.user_id
        ).first() if lawyer else None

        title = (
            f"تدريب: {trainee_user.full_name if trainee_user else 'متدرب'}"
            f" - {lawyer_user.full_name if lawyer_user else 'محامٍ مشرف'}"
        )
    elif conversation.conversation_type == "support":
        user = db.query(User).filter(
            User.id == conversation.user_id
        ).first()

        title = (
            f"دعم المستخدم: {user.full_name if user else 'مستخدم'}"
        )
    else:
        raise HTTPException(400, "نوع المحادثة غير صالح")

    return {
        "id": conversation.id,
        "type": conversation.conversation_type,
        "title": title,
        "peer_user_id": peer_user_id,
        "status": conversation.status,
        "created_at": (
            conversation.created_at.isoformat()
            if conversation.created_at else None
        ),
        "updated_at": (
            conversation.updated_at.isoformat()
            if conversation.updated_at else None
        )
    }


@app.post("/messaging/friends/{friend_user_id}")
def open_friend_legal_conversation(
    friend_user_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_lawyer_account(current_user)

    if not current_user.is_active:
        raise HTTPException(403, "حسابك غير نشط")

    if friend_user_id == current_user.id:
        raise HTTPException(400, "لا يمكنك فتح محادثة مع نفسك")

    friend = db.query(User).filter(
        User.id == friend_user_id
    ).first()

    if not friend:
        raise HTTPException(404, "المحامي غير موجود")

    require_lawyer_account(friend)

    if not friend.is_active:
        raise HTTPException(403, "حساب المحامي غير نشط")

    first_id, second_id = sorted(
        [current_user.id, friend_user_id]
    )

    try:
        db.execute(
            text(
                "SELECT pg_advisory_xact_lock("
                "hashtextextended(:pair_key, 0))"
            ),
            {
                "pair_key":
                    "legalnet-friend-chat:" + first_id + ":" + second_id
            }
        )

        friendship = db.query(LawyerFriendship).filter(
            LawyerFriendship.status == "accepted",
            (
                (LawyerFriendship.requester_id == first_id)
                & (LawyerFriendship.addressee_id == second_id)
            ) | (
                (LawyerFriendship.requester_id == second_id)
                & (LawyerFriendship.addressee_id == first_id)
            )
        ).first()

        if not friendship:
            raise HTTPException(
                403, "يجب قبول طلب الصداقة أولاً"
            )

        conversation = db.query(LegalConversation).filter(
            LegalConversation.conversation_type == "friendship",
            LegalConversation.user_id == first_id,
            LegalConversation.friend_user_id == second_id
        ).first()

        if not conversation:
            conversation = LegalConversation(
                conversation_type="friendship",
                user_id=first_id,
                friend_user_id=second_id,
                status="open"
            )
            db.add(conversation)
            db.flush()

        get_legal_conversation_access(conversation, current_user, db)
        db.commit()
        db.refresh(conversation)

    except Exception:
        db.rollback()
        raise


    return legal_conversation_payload(
        conversation, db, current_user
    )


@app.get("/messaging/conversations")
def list_my_legal_conversations(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    result = []

    if current_user.role == UserRole.TRAINEE:
        trainee = db.query(Trainee).filter(
            Trainee.user_id == current_user.id
        ).first()

        conversation = ensure_training_conversation(trainee, db)

        if conversation:
            result.append(
                legal_conversation_payload(conversation, db)
            )

    elif current_user.role == UserRole.LAWYER:
        lawyer = db.query(Lawyer).filter(
            Lawyer.user_id == current_user.id
        ).first()

        if lawyer:
            trainees = db.query(Trainee).filter(
                Trainee.supervisor_id == lawyer.id,
                Trainee.training_status.in_([
                    TrainingStatus.ACTIVE,
                    TrainingStatus.COMPLETED
                ])
            ).all()

            for trainee in trainees:
                conversation = ensure_training_conversation(
                    trainee, db
                )
                if conversation:
                    result.append(
                        legal_conversation_payload(conversation, db)
                    )

    if current_user.role == UserRole.LAWYER:
        friend_conversations = db.query(LegalConversation).filter(
            LegalConversation.conversation_type == "friendship",
            (
                (LegalConversation.user_id == current_user.id)
                | (LegalConversation.friend_user_id == current_user.id)
            )
        ).order_by(
            LegalConversation.updated_at.desc()
        ).all()

        for friend_conversation in friend_conversations:
            try:
                get_legal_conversation_access(
                    friend_conversation, current_user, db
                )
                result.append(
                    legal_conversation_payload(
                        friend_conversation, db, current_user
                    )
                )
            except HTTPException:
                continue

    if current_user.role != UserRole.ADMIN:
        support_rows = db.query(LegalConversation).filter(
            LegalConversation.conversation_type == "support",
            LegalConversation.user_id == current_user.id
        ).order_by(
            LegalConversation.updated_at.desc()
        ).all()

        result.extend(
            legal_conversation_payload(row, db)
            for row in support_rows
        )

    return sorted(
        result,
        key=lambda item: item["updated_at"] or "",
        reverse=True
    )


@app.post("/messaging/support")
def open_support_conversation(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role == UserRole.ADMIN:
        raise HTTPException(
            403, "الإدارة لا تفتح محادثة دعم بصفتها مستخدماً"
        )

    conversation = db.query(LegalConversation).filter(
        LegalConversation.conversation_type == "support",
        LegalConversation.user_id == current_user.id,
        LegalConversation.status == "open"
    ).first()

    if not conversation:
        conversation = LegalConversation(
            conversation_type="support",
            user_id=current_user.id,
            status="open"
        )
        db.add(conversation)
        db.commit()
        db.refresh(conversation)

    return legal_conversation_payload(conversation, db)


@app.get("/admin/messaging/support-conversations")
def admin_list_support_conversations(
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    rows = db.query(LegalConversation).filter(
        LegalConversation.conversation_type == "support"
    ).order_by(
        LegalConversation.updated_at.desc()
    ).limit(200).all()

    return [
        legal_conversation_payload(row, db)
        for row in rows
    ]


@app.get("/messaging/{conversation_id}/messages")
def get_legal_conversation_messages(
    conversation_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id
    ).first()

    if not conversation:
        raise HTTPException(404, "المحادثة غير موجودة")

    get_legal_conversation_access(
        conversation, current_user, db
    )

    messages = db.query(LegalConversationMessage).filter(
        LegalConversationMessage.conversation_id == conversation.id
    ).order_by(
        LegalConversationMessage.created_at.asc()
    ).limit(500).all()

    result = []

    for item in messages:
        sender_name = db.query(User.full_name).filter(
            User.id == item.sender_id
        ).scalar() or "مستخدم"

        result.append({
            "id": item.id,
            "sender_id": item.sender_id,
            "sender_name": sender_name,
            "content": item.content,
            "created_at": (
                item.created_at.isoformat()
                if item.created_at else None
            ),
            "attachments": attachments_for_message(db, item.id)
        })

    return result


@app.post("/messaging/{conversation_id}/messages")
def send_legal_conversation_message(
    conversation_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id
    ).first()

    if not conversation:
        raise HTTPException(404, "المحادثة غير موجودة")

    if conversation.conversation_type == "friendship":
        _friendship_pair_lock(
            db, conversation.user_id, conversation.friend_user_id
        )
    get_legal_conversation_access(
        conversation, current_user, db
    )

    if conversation.status != "open":
        raise HTTPException(409, "هذه المحادثة مغلقة")

    content = str(data.get("content") or "").strip()

    if not content:
        raise HTTPException(400, "محتوى الرسالة مطلوب")

    if len(content) > 5000:
        raise HTTPException(
            400, "الرسالة تتجاوز الحد المسموح"
        )

    message = LegalConversationMessage(
        conversation_id=conversation.id,
        sender_id=current_user.id,
        content=content
    )

    conversation.updated_at = datetime.datetime.now(timezone.utc)

    db.add(message)
    db.commit()
    db.refresh(message)

    if conversation.conversation_type == "friendship":
        recipient_id = (
            conversation.friend_user_id
            if current_user.id == conversation.user_id
            else conversation.user_id
        )

        try:
            send_notification_to_user(
                recipient_id,
                "رسالة جديدة",
                f"أرسل {current_user.full_name} رسالة جديدة",
                db=db,
                notification_type="new_message",
                target_type="conversation",
                target_id=conversation.id,
                dedupe_key=f"legal_message:{message.id}"
            )
        except Exception:
            db.rollback()
            warnings.warn("تعذر إرسال إشعار رسالة الصداقة")

    return {
        "msg": "تم إرسال الرسالة",
        "message_id": message.id
    }


def filebase_s3_client():
    import boto3
    from botocore.config import Config

    required = (
        "FILEBASE_KEY", "FILEBASE_SECRET", "FILEBASE_BUCKET",
        "FILEBASE_ENDPOINT", "FILEBASE_REGION"
    )
    if any(not os.getenv(name) for name in required):
        raise HTTPException(503, "تخزين المرفقات غير مهيأ")

    return boto3.client(
        "s3",
        endpoint_url=os.environ["FILEBASE_ENDPOINT"],
        aws_access_key_id=os.environ["FILEBASE_KEY"],
        aws_secret_access_key=os.environ["FILEBASE_SECRET"],
        region_name=os.environ["FILEBASE_REGION"],
        config=Config(signature_version="s3v4"),
    )


ATTACHMENT_MAX_BYTES = 15 * 1024 * 1024

ATTACHMENT_TYPES = {
    ".pdf": {"application/pdf"},
    ".doc": {"application/msword"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    },
    ".png": {"image/png"},
    ".jpg": {"image/jpeg"},
    ".jpeg": {"image/jpeg"},
    ".webp": {"image/webp"},
    ".txt": {"text/plain"},
    ".mp3": {"audio/mpeg"},
    ".m4a": {"audio/mp4", "audio/x-m4a"},
    ".mp4": {"audio/mp4", "video/mp4"},
    ".wav": {"audio/wav", "audio/x-wav"},
    ".ogg": {"audio/ogg", "application/ogg"},
    ".webm": {"audio/webm", "video/webm"},
    ".aac": {"audio/aac", "audio/x-aac"},
}

def validate_attachment(upload):
    import os as _os

    filename = _os.path.basename((upload.filename or "").replace("\\\\", "/"))
    ext = _os.path.splitext(filename)[1].lower()
    allowed = ATTACHMENT_TYPES.get(ext)

    if not filename or not allowed:
        raise HTTPException(415, "نوع الملف غير مسموح")

    preferred_types = {
        ".pdf": "application/pdf",
        ".doc": "application/msword",
        ".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".webp": "image/webp",
        ".txt": "text/plain",
        ".mp3": "audio/mpeg",
        ".m4a": "audio/mp4",
        ".mp4": "video/mp4",
        ".wav": "audio/wav",
        ".ogg": "audio/ogg",
        ".webm": "audio/webm",
        ".aac": "audio/aac",
    }

    content_type = (upload.content_type or "").split(";")[0].strip().lower()

    # Android وبعض المتصفحات ترسل MIME عاماً أو فارغاً.
    # في هذه الحالة نستخدم النوع القياسي الموافق للامتداد.
    if content_type in ("", "application/octet-stream"):
        content_type = preferred_types[ext]

    if content_type not in allowed:
        raise HTTPException(415, "نوع الملف لا يطابق امتداده")

    return filename, content_type

def upload_attachment_to_filebase(object_key, content, content_type):
    client = filebase_s3_client()
    client.put_object(
        Bucket=os.environ["FILEBASE_BUCKET"],
        Key=object_key,
        Body=content,
        ContentType=content_type,
    )


def delete_attachment_from_filebase(object_key):
    try:
        filebase_s3_client().delete_object(
            Bucket=os.environ["FILEBASE_BUCKET"],
            Key=object_key,
        )
    except Exception:
        warnings.warn("تعذر حذف ملف مرفق من التخزين الخارجي")


def attachment_payload(item):
    return {
        "id": item.id,
        "filename": item.original_filename,
        "content_type": item.content_type,
        "size_bytes": item.size_bytes,
        "download_url": "/messaging/attachments/" + item.id,
        "created_at": item.created_at.isoformat() if item.created_at else None,
    }


def attachments_for_message(db, message_id, consultation=False):
    column = (
        LegalMessageAttachment.consultation_message_id
        if consultation else LegalMessageAttachment.legal_message_id
    )
    rows = db.query(LegalMessageAttachment).filter(
        column == message_id
    ).order_by(LegalMessageAttachment.created_at.asc()).all()
    return [attachment_payload(row) for row in rows]


def save_message_attachment(
    upload, message, current_user, db, consultation=False
):
    filename, content_type = validate_attachment(upload)
    content = upload.file.read(ATTACHMENT_MAX_BYTES + 1)

    if not content:
        raise HTTPException(400, "الملف فارغ")
    if len(content) > ATTACHMENT_MAX_BYTES:
        raise HTTPException(413, "الحد الأقصى لحجم الملف 15 ميغابايت")

    object_key = "legalnet-private/" + uuid.uuid4().hex
    uploaded = False

    try:
        upload_attachment_to_filebase(object_key, content, content_type)
        uploaded = True

        item = LegalMessageAttachment(
            legal_message_id=None if consultation else message.id,
            consultation_message_id=message.id if consultation else None,
            uploader_id=current_user.id,
            object_key=object_key,
            original_filename=filename[:255],
            content_type=content_type,
            size_bytes=len(content),
        )
        db.add(item)
        db.commit()
        db.refresh(item)
        return item
    except Exception:
        db.rollback()
        if uploaded:
            delete_attachment_from_filebase(object_key)
        raise


@app.post("/consultations/{cons_id}/attachments")
def upload_consultation_attachment(
    cons_id: str,
    upload: UploadFile = File(...),
    caption: str = Form(""),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    cons = db.query(Consultation).filter(Consultation.id == cons_id).first()
    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    message = Message(
        consultation_id=cons_id,
        sender_id=current_user.id,
        content=caption.strip()[:1000] or "أرسل مرفقاً",
    )
    db.add(message)
    db.flush()

    try:
        attachment = save_message_attachment(
            upload, message, current_user, db, consultation=True
        )
        return {
            "msg": "تم إرسال المرفق",
            "message_id": message.id,
            "attachment": attachment_payload(attachment),
        }
    except Exception:
        db.rollback()
        raise


@app.post("/messaging/{conversation_id}/attachments")
def upload_legal_conversation_attachment(
    conversation_id: str,
    upload: UploadFile = File(...),
    caption: str = Form(""),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id
    ).first()
    if not conversation:
        raise HTTPException(404, "المحادثة غير موجودة")

    if conversation.conversation_type == "friendship":
        _friendship_pair_lock(
            db, conversation.user_id, conversation.friend_user_id
        )

    get_legal_conversation_access(conversation, current_user, db)

    if conversation.status != "open":
        raise HTTPException(409, "هذه المحادثة مغلقة")

    message = LegalConversationMessage(
        conversation_id=conversation.id,
        sender_id=current_user.id,
        content=caption.strip()[:1000] or "أرسل مرفقاً",
    )
    db.add(message)
    db.flush()

    try:
        attachment = save_message_attachment(
            upload, message, current_user, db, consultation=False
        )
        conversation.updated_at = datetime.datetime.now(timezone.utc)
        db.commit()
        db.refresh(attachment)
        return {
            "msg": "تم إرسال المرفق",
            "message_id": message.id,
            "attachment": attachment_payload(attachment),
        }
    except Exception:
        db.rollback()
        raise


@app.get("/messaging/attachments/{attachment_id}")
def download_legal_message_attachment(
    attachment_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db),
):
    from urllib.parse import quote

    item = db.query(LegalMessageAttachment).filter(
        LegalMessageAttachment.id == attachment_id
    ).first()
    if not item:
        raise HTTPException(404, "المرفق غير موجود")

    if item.legal_message_id:
        message = db.query(LegalConversationMessage).filter(
            LegalConversationMessage.id == item.legal_message_id
        ).first()
        if not message:
            raise HTTPException(404, "الرسالة غير موجودة")
        conversation = db.query(LegalConversation).filter(
            LegalConversation.id == message.conversation_id
        ).first()
        if not conversation:
            raise HTTPException(404, "المحادثة غير موجودة")
        get_legal_conversation_access(conversation, current_user, db)
    else:
        message = db.query(Message).filter(
            Message.id == item.consultation_message_id
        ).first()
        if not message:
            raise HTTPException(404, "الرسالة غير موجودة")
        cons = db.query(Consultation).filter(
            Consultation.id == message.consultation_id
        ).first()
        if not cons:
            raise HTTPException(404, "الاستشارة غير موجودة")
        verify_consultation_messaging_access(cons, current_user, db)

    try:
        result = filebase_s3_client().get_object(
            Bucket=os.environ["FILEBASE_BUCKET"],
            Key=item.object_key,
        )
        content = result["Body"].read()
        result["Body"].close()
    except Exception:
        raise HTTPException(502, "تعذر استرجاع المرفق من التخزين")

    filename = quote(item.original_filename)
    return Response(
        content=content,
        media_type=item.content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{filename}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        },
    )




# ===== LEGALNET MESSAGE EDIT / PERMANENT DELETE =====

def permanently_delete_message_attachments(db, message, consultation=False):
    column = (
        LegalMessageAttachment.consultation_message_id
        if consultation
        else LegalMessageAttachment.legal_message_id
    )

    attachments = db.query(LegalMessageAttachment).filter(
        column == message.id
    ).all()

    # حذف الملفات من التخزين الخاص أولاً.
    # لا نكمل إذا فشل حذف أي ملف.
    for attachment in attachments:
        try:
            filebase_s3_client().delete_object(
                Bucket=os.environ["FILEBASE_BUCKET"],
                Key=attachment.object_key,
            )
        except Exception:
            raise HTTPException(
                502,
                "تعذر حذف أحد المرفقات من التخزين؛ لم تكتمل عملية الحذف"
            )

    for attachment in attachments:
        db.delete(attachment)

    db.flush()


@app.put("/consultations/{cons_id}/messages/{message_id}")
def edit_consultation_message(
    cons_id: str,
    message_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    message = db.query(Message).filter(
        Message.id == message_id,
        Message.consultation_id == cons_id
    ).first()

    if not message:
        raise HTTPException(404, "الرسالة غير موجودة")

    if message.sender_id != current_user.id:
        raise HTTPException(403, "يمكنك تعديل رسائلك فقط")

    content = str(data.get("content") or "").strip()

    if not content or len(content) > 5000:
        raise HTTPException(400, "محتوى الرسالة غير صالح")

    message.content = content
    db.commit()

    return {"msg": "تم تعديل الرسالة"}


@app.delete("/consultations/{cons_id}/messages/{message_id}")
def delete_consultation_message(
    cons_id: str,
    message_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    cons = db.query(Consultation).filter(
        Consultation.id == cons_id
    ).first()

    if not cons:
        raise HTTPException(404, "الاستشارة غير موجودة")

    verify_consultation_messaging_access(cons, current_user, db)

    message = db.query(Message).filter(
        Message.id == message_id,
        Message.consultation_id == cons_id
    ).first()

    if not message:
        raise HTTPException(404, "الرسالة غير موجودة")

    if message.sender_id != current_user.id:
        raise HTTPException(403, "يمكنك حذف رسائلك فقط")

    try:
        permanently_delete_message_attachments(
            db, message, consultation=True
        )
        db.delete(message)
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر إتمام حذف الرسالة")

    return {"msg": "تم حذف الرسالة نهائياً"}


@app.put("/messaging/{conversation_id}/messages/{message_id}")
def edit_legal_conversation_message(
    conversation_id: str,
    message_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id
    ).first()

    if not conversation:
        raise HTTPException(404, "المحادثة غير موجودة")

    if conversation.conversation_type == "friendship":
        _friendship_pair_lock(
            db, conversation.user_id, conversation.friend_user_id
        )

    get_legal_conversation_access(conversation, current_user, db)

    if conversation.status != "open":
        raise HTTPException(409, "هذه المحادثة مغلقة")

    message = db.query(LegalConversationMessage).filter(
        LegalConversationMessage.id == message_id,
        LegalConversationMessage.conversation_id == conversation_id
    ).first()

    if not message:
        raise HTTPException(404, "الرسالة غير موجودة")

    if message.sender_id != current_user.id:
        raise HTTPException(403, "يمكنك تعديل رسائلك فقط")

    content = str(data.get("content") or "").strip()

    if not content or len(content) > 5000:
        raise HTTPException(400, "محتوى الرسالة غير صالح")

    message.content = content
    conversation.updated_at = datetime.datetime.now(timezone.utc)
    db.commit()

    return {"msg": "تم تعديل الرسالة"}


@app.delete("/messaging/{conversation_id}/messages/{message_id}")
def delete_legal_conversation_message(
    conversation_id: str,
    message_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id
    ).first()

    if not conversation:
        raise HTTPException(404, "المحادثة غير موجودة")

    if conversation.conversation_type == "friendship":
        _friendship_pair_lock(
            db, conversation.user_id, conversation.friend_user_id
        )

    get_legal_conversation_access(conversation, current_user, db)

    if conversation.status != "open":
        raise HTTPException(409, "هذه المحادثة مغلقة")

    message = db.query(LegalConversationMessage).filter(
        LegalConversationMessage.id == message_id,
        LegalConversationMessage.conversation_id == conversation_id
    ).first()

    if not message:
        raise HTTPException(404, "الرسالة غير موجودة")

    if message.sender_id != current_user.id:
        raise HTTPException(403, "يمكنك حذف رسائلك فقط")

    try:
        permanently_delete_message_attachments(db, message)
        db.delete(message)
        conversation.updated_at = datetime.datetime.now(timezone.utc)
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر إتمام حذف الرسالة")

    return {"msg": "تم حذف الرسالة نهائياً"}


@app.delete("/admin/messaging/{conversation_id}/messages/{message_id}")
def admin_delete_support_message(
    conversation_id: str,
    message_id: str,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id,
        LegalConversation.conversation_type == "support"
    ).first()

    if not conversation:
        raise HTTPException(404, "محادثة الدعم غير موجودة")

    message = db.query(LegalConversationMessage).filter(
        LegalConversationMessage.id == message_id,
        LegalConversationMessage.conversation_id == conversation_id
    ).first()

    if not message:
        raise HTTPException(404, "الرسالة غير موجودة")

    try:
        permanently_delete_message_attachments(db, message)
        db.delete(message)
        conversation.updated_at = datetime.datetime.now(timezone.utc)
        db.commit()
    except HTTPException:
        db.rollback()
        raise
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر إتمام حذف الرسالة")

    return {"msg": "تم حذف الرسالة نهائياً"}

# ===== END MESSAGE EDIT / PERMANENT DELETE =====



@app.put("/admin/messaging/{conversation_id}/close")
def admin_close_support_conversation(
    conversation_id: str,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    conversation = db.query(LegalConversation).filter(
        LegalConversation.id == conversation_id,
        LegalConversation.conversation_type == "support"
    ).first()

    if not conversation:
        raise HTTPException(
            404, "محادثة الدعم غير موجودة"
        )

    conversation.status = "closed"
    conversation.updated_at = datetime.datetime.now(timezone.utc)

    db.commit()

    return {"msg": "تم إغلاق محادثة الدعم"}




# ============================================================
# LegalNet: Lawyer Friendship API
# ============================================================

def community_attachment_payload(item):
    return {
        "id": item.id,
        "filename": item.original_filename,
        "content_type": item.content_type,
        "size_bytes": item.size_bytes,
        "download_url": "/api/community/attachments/" + item.id,
        "created_at": (
            item.created_at.isoformat()
            if item.created_at else None
        ),
    }


def require_community_member(user):
    allowed_roles = (
        UserRole.LAWYER,
        UserRole.TRAINEE,
        UserRole.CLIENT,
    )
    if user.role not in allowed_roles:
        raise HTTPException(
            403,
            "المجتمع القانوني متاح للمحامين والمتدربين والموكلين فقط"
        )


def serialize_community_post(post, db, current_user):
    author = db.query(User).filter(
        User.id == post.author_id
    ).first()

    profile = None
    if author:
        if author.role == UserRole.LAWYER:
            profile = author.lawyer_profile
        elif author.role == UserRole.TRAINEE:
            profile = author.trainee_profile
        elif author.role == UserRole.CLIENT:
            profile = author.client_profile

    reactions = db.query(CommunityReaction).filter(
        CommunityReaction.post_id == post.id
    ).count()

    comments = db.query(CommunityComment).filter(
        CommunityComment.post_id == post.id,
        CommunityComment.status == "published"
    ).count()

    liked = db.query(CommunityReaction.id).filter(
        CommunityReaction.post_id == post.id,
        CommunityReaction.user_id == current_user.id
    ).first() is not None

    bookmarked = db.query(CommunityBookmark.id).filter(
        CommunityBookmark.post_id == post.id,
        CommunityBookmark.user_id == current_user.id
    ).first() is not None

    try:
        tags = json.loads(post.tags) if post.tags else []
        if not isinstance(tags, list):
            tags = []
    except (ValueError, TypeError):
        tags = []

    author_data = None
    if author:
        role_value = getattr(author.role, "value", str(author.role))
        author_data = {
            "id": author.id,
            "full_name": author.full_name,
            "role": role_value,
            "profile_image": getattr(profile, "profile_image", None),
            "specialties": (
                getattr(profile, "specialties", None)
                if author.role == UserRole.LAWYER else None
            ),
            "city": getattr(profile, "city", None),
        }

    return {
        "id": post.id,
        "title": post.title,
        "body": post.body,
        "category": post.category,
        "legal_question": post.legal_question,
        "tags": tags,
        "created_at": post.created_at,
        "updated_at": post.updated_at,
        "author": author_data,
        "reactions_count": reactions,
        "comments_count": comments,
        "is_liked": liked,
        "is_bookmarked": bookmarked,
    }


def get_visible_community_post(db, post_id):
    post = db.query(CommunityPost).filter(
        CommunityPost.id == post_id,
        CommunityPost.status == "published"
    ).first()

    if not post:
        raise HTTPException(404, "المنشور غير موجود أو غير متاح")

    return post


def require_lawyer_account(user):
    if user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")


def serialize_lawyer_friend(user):
    profile = user.lawyer_profile
    return {
        "id": user.id,
        "full_name": user.full_name,
        "city": profile.city if profile else None,
        "country": profile.country if profile else None,
        "bio": profile.bio if profile else None,
        "specialties": profile.specialties if profile else None,
        "years_experience": profile.years_experience if profile else 0,
        "profile_image": profile.profile_image if profile else None,
    }


@app.get("/api/community/friends/search")
def search_lawyer_friends(
    q: str = Query("", max_length=100),
    limit: int = Query(20, ge=1, le=50),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_lawyer_account(current_user)

    query = db.query(User).join(
        Lawyer, Lawyer.user_id == User.id
    ).filter(
        User.role == UserRole.LAWYER,
        User.is_active == 1,
        User.id != current_user.id
    )

    if q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            User.full_name.ilike(term)
        )

    lawyers = query.order_by(User.full_name.asc()).limit(limit).all()

    return {
        "lawyers": [serialize_lawyer_friend(user) for user in lawyers]
    }


@app.get("/api/community/friends")
def get_lawyer_friends(
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    friendships = db.query(LawyerFriendship).filter(
        LawyerFriendship.status == "accepted",
        LawyerFriendship.deletion_status != "pending",
        (
            (LawyerFriendship.requester_id == current_user.id) |
            (LawyerFriendship.addressee_id == current_user.id)
        )
    ).order_by(LawyerFriendship.updated_at.desc()).all()

    friend_ids = [
        item.addressee_id if item.requester_id == current_user.id
        else item.requester_id
        for item in friendships
    ]

    users = db.query(User).filter(
        User.id.in_(friend_ids),
        User.role == UserRole.LAWYER,
        User.is_active == 1
    ).all() if friend_ids else []

    user_map = {user.id: user for user in users}

    return {
        "friends": [
            serialize_lawyer_friend(user_map[user_id])
            for user_id in friend_ids if user_id in user_map
        ],
        "count": len([user_id for user_id in friend_ids if user_id in user_map])
    }


@app.get("/api/community/friends/requests")
def get_lawyer_friend_requests(
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    incoming = db.query(LawyerFriendship).filter(
        LawyerFriendship.addressee_id == current_user.id,
        LawyerFriendship.status == "pending"
    ).order_by(LawyerFriendship.created_at.desc()).all()

    outgoing = db.query(LawyerFriendship).filter(
        LawyerFriendship.requester_id == current_user.id,
        LawyerFriendship.status == "pending"
    ).order_by(LawyerFriendship.created_at.desc()).all()

    incoming_ids = [item.requester_id for item in incoming]
    outgoing_ids = [item.addressee_id for item in outgoing]
    all_ids = set(incoming_ids + outgoing_ids)

    users = db.query(User).filter(User.id.in_(all_ids)).all() if all_ids else []
    user_map = {user.id: user for user in users}

    return {
        "incoming": [
            {
                "request_id": item.id,
                "created_at": item.created_at,
                "lawyer": serialize_lawyer_friend(user_map[item.requester_id])
            }
            for item in incoming if item.requester_id in user_map
        ],
        "outgoing": [
            {
                "request_id": item.id,
                "created_at": item.created_at,
                "lawyer": serialize_lawyer_friend(user_map[item.addressee_id])
            }
            for item in outgoing if item.addressee_id in user_map
        ]
    }


@app.post("/api/community/friends/requests/{lawyer_user_id}")
def send_lawyer_friend_request(
    lawyer_user_id: str,
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    if lawyer_user_id == current_user.id:
        raise HTTPException(400, "لا يمكنك إرسال طلب صداقة لنفسك")

    target = db.query(User).filter(
        User.id == lawyer_user_id,
        User.role == UserRole.LAWYER,
        User.is_active == 1
    ).first()

    if not target:
        raise HTTPException(404, "المحامي غير موجود أو حسابه غير نشط")

    # تسلسل طلبات الصداقة المتزامنة بين المحاميين نفسيهما
    pair_key = "legalnet-friend-chat:" + ":".join(sorted([current_user.id, lawyer_user_id]))
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:pair_key, 0))"),
        {"pair_key": pair_key}
    )

    existing = db.query(LawyerFriendship).filter(
        (
            (LawyerFriendship.requester_id == current_user.id) &
            (LawyerFriendship.addressee_id == lawyer_user_id)
        ) |
        (
            (LawyerFriendship.requester_id == lawyer_user_id) &
            (LawyerFriendship.addressee_id == current_user.id)
        )
    ).first()

    if existing:
        if getattr(existing, "deletion_status", "none") == "pending":
            raise HTTPException(409, "تجري إزالة الصداقة السابقة؛ أعد المحاولة بعد اكتمالها")
        if existing.status == "accepted":
            raise HTTPException(409, "هذا المحامي موجود بالفعل ضمن أصدقائك")
        if existing.status == "pending":
            raise HTTPException(409, "يوجد طلب صداقة قائم بالفعل")
        if existing.status == "rejected":
            raise HTTPException(409, "طلب الصداقة السابق مرفوض")
        if existing.status == "cancelled":
            # إعادة استخدام السجل الملغى بالاتجاه الجديد
            existing.requester_id = current_user.id
            existing.addressee_id = target.id
            existing.status = "pending"
            existing.updated_at = datetime.datetime.now(timezone.utc)
            db.commit()
            send_notification_to_user(
                target.id,
                "طلب صداقة جديد",
                f"أرسل لك المحامي {current_user.full_name} طلب صداقة.",
                notification_type="friend_request",
                target_type="friend_request",
                target_id=existing.id,
                dedupe_key=f"friend_request:{existing.id}:{existing.updated_at.isoformat()}"
            )
            return {"message": "تم إرسال طلب الصداقة", "request_id": existing.id}

    friendship = LawyerFriendship(
        requester_id=current_user.id,
        addressee_id=target.id,
        status="pending"
    )
    db.add(friendship)

    try:
        db.commit()
        db.refresh(friendship)
    except Exception:
        db.rollback()
        raise HTTPException(409, "تعذر إنشاء الطلب، ربما يوجد طلب آخر قائم")

    send_notification_to_user(
        target.id,
        "طلب صداقة جديد",
        f"أرسل لك المحامي {current_user.full_name} طلب صداقة.",
        notification_type="friend_request",
        target_type="friend_request",
        target_id=friendship.id,
        dedupe_key=f"friend_request:{friendship.id}:{friendship.updated_at.isoformat()}"
    )

    return {"message": "تم إرسال طلب الصداقة", "request_id": friendship.id}


@app.post("/api/community/friends/requests/{request_id}/accept")
def accept_lawyer_friend_request(
    request_id: str,
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    pair_row = db.query(
        LawyerFriendship.requester_id,
        LawyerFriendship.addressee_id
    ).filter(LawyerFriendship.id == request_id).first()

    if not pair_row:
        raise HTTPException(404, "طلب الصداقة غير موجود")

    pair_key = "legalnet-friend-chat:" + ":".join(sorted(pair_row))
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:pair_key, 0))"),
        {"pair_key": pair_key}
    )

    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == request_id,
        LawyerFriendship.addressee_id == current_user.id,
        LawyerFriendship.status == "pending"
    ).first()

    if not friendship:
        raise HTTPException(404, "طلب الصداقة غير موجود أو لم يعد متاحاً")

    requester = db.query(User).filter(
        User.id == friendship.requester_id,
        User.role == UserRole.LAWYER,
        User.is_active == 1
    ).first()

    if not requester:
        raise HTTPException(404, "صاحب الطلب غير موجود أو حسابه غير نشط")

    friendship.status = "accepted"
    friendship.updated_at = datetime.datetime.now(timezone.utc)
    db.commit()

    send_notification_to_user(
        requester.id,
        "تم قبول طلب الصداقة",
        f"قبل المحامي {current_user.full_name} طلب الصداقة.",
        notification_type="friend_accepted",
        target_type="friend_request",
        target_id=friendship.id,
        dedupe_key=f"friend_accepted:{friendship.id}:{friendship.updated_at.isoformat()}"
    )

    return {"message": "تم قبول طلب الصداقة"}


@app.post("/api/community/friends/requests/{request_id}/reject")
def reject_lawyer_friend_request(
    request_id: str,
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    pair_row = db.query(
        LawyerFriendship.requester_id,
        LawyerFriendship.addressee_id
    ).filter(LawyerFriendship.id == request_id).first()

    if not pair_row:
        raise HTTPException(404, "طلب الصداقة غير موجود")

    pair_key = "legalnet-friend-chat:" + ":".join(sorted(pair_row))
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:pair_key, 0))"),
        {"pair_key": pair_key}
    )

    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == request_id,
        LawyerFriendship.addressee_id == current_user.id,
        LawyerFriendship.status == "pending"
    ).first()

    if not friendship:
        raise HTTPException(404, "طلب الصداقة غير موجود أو لم يعد متاحاً")

    friendship.status = "rejected"
    friendship.updated_at = datetime.datetime.now(timezone.utc)
    db.commit()

    return {"message": "تم رفض طلب الصداقة"}


@app.delete("/api/community/friends/requests/{request_id}")
def cancel_lawyer_friend_request(
    request_id: str,
    current_user=Depends(get_current_user),
    db: Session=Depends(get_db)
):
    require_lawyer_account(current_user)

    pair_row = db.query(
        LawyerFriendship.requester_id,
        LawyerFriendship.addressee_id
    ).filter(LawyerFriendship.id == request_id).first()

    if not pair_row:
        raise HTTPException(404, "طلب الصداقة غير موجود")

    pair_key = "legalnet-friend-chat:" + ":".join(sorted(pair_row))
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:pair_key, 0))"),
        {"pair_key": pair_key}
    )

    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == request_id,
        LawyerFriendship.requester_id == current_user.id,
        LawyerFriendship.status == "pending"
    ).first()

    if not friendship:
        raise HTTPException(404, "طلب الصداقة غير موجود أو لم يعد متاحاً")

    friendship.status = "cancelled"
    friendship.updated_at = datetime.datetime.now(timezone.utc)
    db.commit()

    return {"message": "تم إلغاء طلب الصداقة"}



def _friendship_pair_lock(db, first_id, second_id):
    first_id, second_id = sorted([first_id, second_id])
    pair_key = "legalnet-friend-chat:" + first_id + ":" + second_id
    db.execute(
        text("SELECT pg_advisory_xact_lock(hashtextextended(:pair_key, 0))"),
        {"pair_key": pair_key}
    )
    return first_id, second_id


def _finish_friendship_deletion(db, friendship_id):
    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == friendship_id
    ).first()

    if not friendship:
        return False

    # Always acquire the pair lock before locking the friendship row.
    first_id, second_id = _friendship_pair_lock(
        db, friendship.requester_id, friendship.addressee_id
    )

    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == friendship_id
    ).with_for_update().first()

    if not friendship:
        db.commit()
        return False

    if friendship.deletion_status != "pending":
        db.commit()
        return False

    friendship.deletion_attempts = (friendship.deletion_attempts or 0) + 1
    friendship.deletion_last_error = None
    db.flush()

    conversation = db.query(LegalConversation).filter(
        LegalConversation.conversation_type == "friendship",
        LegalConversation.user_id == first_id,
        LegalConversation.friend_user_id == second_id
    ).first()

    try:
        if conversation:
            messages = db.query(LegalConversationMessage).filter(
                LegalConversationMessage.conversation_id == conversation.id
            ).all()

            for message in messages:
                attachments = db.query(LegalMessageAttachment).filter(
                    LegalMessageAttachment.legal_message_id == message.id
                ).all()

                # Delete remote objects first. S3 DeleteObject is safe to retry.
                for attachment in attachments:
                    filebase_s3_client().delete_object(
                        Bucket=os.environ["FILEBASE_BUCKET"],
                        Key=attachment.object_key
                    )

                for attachment in attachments:
                    db.delete(attachment)

            db.flush()

            for message in messages:
                db.delete(message)

            db.flush()
            db.delete(conversation)

        db.delete(friendship)
        db.commit()
        return True

    except Exception as exc:
        db.rollback()

        # Persist retry state in a fresh transaction after a failed attempt.
        _friendship_pair_lock(db, first_id, second_id)

        retry_row = db.query(LawyerFriendship).filter(
            LawyerFriendship.id == friendship_id
        ).with_for_update().first()

        if retry_row:
            retry_row.deletion_status = "pending"
            retry_row.deletion_attempts = (retry_row.deletion_attempts or 0) + 1
            retry_row.deletion_last_error = str(exc)[:1500]
            if not retry_row.deletion_started_at:
                retry_row.deletion_started_at = datetime.datetime.now(timezone.utc)
            db.commit()

        raise HTTPException(
            502,
            "لم يكتمل حذف مرفقات المحادثة. حُفظت حالة الحذف ويمكن إعادة المحاولة."
        )


@app.delete("/api/community/friends/{lawyer_user_id}")
def remove_lawyer_friend(
    lawyer_user_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_lawyer_account(current_user)

    if lawyer_user_id == current_user.id:
        raise HTTPException(400, "لا يمكنك حذف نفسك من قائمة الأصدقاء")

    first_id, second_id = _friendship_pair_lock(
        db, current_user.id, lawyer_user_id
    )

    friendship = db.query(LawyerFriendship).filter(
        (
            (LawyerFriendship.requester_id == first_id) &
            (LawyerFriendship.addressee_id == second_id)
        ) |
        (
            (LawyerFriendship.requester_id == second_id) &
            (LawyerFriendship.addressee_id == first_id)
        )
    ).with_for_update().first()

    if not friendship:
        raise HTTPException(404, "الصداقة غير موجودة")

    if friendship.status != "accepted" and friendship.deletion_status != "pending":
        raise HTTPException(404, "الصداقة غير موجودة أو لم تعد مقبولة")

    friendship.deletion_status = "pending"
    if not friendship.deletion_started_at:
        friendship.deletion_started_at = datetime.datetime.now(timezone.utc)
    friendship.deletion_last_error = None
    db.commit()

    deleted = _finish_friendship_deletion(db, friendship.id)

    if not deleted:
        raise HTTPException(409, "تعذر إكمال حذف الصداقة؛ أعد المحاولة")

    return {"message": "تم حذف الصداقة ومحادثتها ومرفقاتها نهائياً"}


@app.post("/admin/community/friendships/{friendship_id}/retry-deletion")
def admin_retry_friendship_deletion(
    friendship_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.ADMIN:
        raise HTTPException(403, "هذه العملية متاحة للإدارة فقط")

    friendship = db.query(LawyerFriendship).filter(
        LawyerFriendship.id == friendship_id,
        LawyerFriendship.deletion_status == "pending"
    ).first()

    if not friendship:
        raise HTTPException(404, "لا توجد عملية حذف معلّقة بهذا المعرّف")

    deleted = _finish_friendship_deletion(db, friendship.id)

    if not deleted:
        raise HTTPException(409, "لم تكتمل إعادة محاولة الحذف")

    return {"message": "اكتمل تنظيف المحادثة وحذف سجل الصداقة"}

@app.post("/api/community/posts/{post_id}/attachments")
async def upload_community_post_attachment(
    post_id: str,
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "رفع المرفقات متاح للمحامي صاحب المنشور فقط")

    lock_connection = None
    lock_key = None

    try:
        lock_connection, lock_key = acquire_community_attachment_lock(post_id)

        post = db.query(CommunityPost).filter(
            CommunityPost.id == post_id,
            CommunityPost.status == "published"
        ).with_for_update().first()

        if not post:
            raise HTTPException(404, "المنشور غير موجود أو غير متاح")

        if post.author_id != current_user.id:
            raise HTTPException(403, "لا تملك صلاحية تعديل مرفقات هذا المنشور")

        count = db.query(CommunityPostAttachment).filter(
            CommunityPostAttachment.post_id == post_id
        ).count()

        if count >= COMMUNITY_ATTACHMENT_MAX_COUNT:
            raise HTTPException(400, "الحد الأقصى 10 مرفقات للمنشور")

        filename, content_type = validate_attachment(file)
        content = await file.read(ATTACHMENT_MAX_BYTES + 1)

        if not content:
            raise HTTPException(400, "الملف فارغ")

        if len(content) > ATTACHMENT_MAX_BYTES:
            raise HTTPException(413, "الحد الأقصى لحجم الملف 15 ميغابايت")

        try:
            validate_community_attachment(
                filename,
                content,
                declared_content_type=content_type,
            )
        except AttachmentValidationError as exc:
            raise HTTPException(415, str(exc))

        object_key = "legalnet-private/community/" + uuid.uuid4().hex

        item = CommunityPostAttachment(
            post_id=post.id,
            uploader_id=current_user.id,
            object_key=object_key,
            original_filename=filename[:255],
            content_type=content_type,
            size_bytes=len(content),
            storage_status="uploading"
        )

        # تسجيل المرفق قبل رفع الملف إلى التخزين.
        db.add(item)
        try:
            db.commit()
        except Exception:
            db.rollback()
            raise HTTPException(500, "تعذر تسجيل المرفق قبل رفعه")

        try:
            upload_attachment_to_filebase(
                object_key, content, content_type
            )
        except Exception:
            try:
                filebase_s3_client().delete_object(
                    Bucket=os.environ["FILEBASE_BUCKET"],
                    Key=object_key
                )
                db.delete(item)
                db.commit()
            except Exception:
                db.rollback()
                warnings.warn(
                    "تعذر تنظيف مرفق مجتمع فاشل؛ "
                    "بقي سجل uploading للمراجعة الإدارية"
                )

            raise HTTPException(502, "تعذر رفع المرفق إلى التخزين")

        try:
            current_post = db.query(CommunityPost).filter(
                CommunityPost.id == post_id
            ).with_for_update().first()

            if (
                not current_post
                or current_post.status != "published"
                or current_post.author_id != current_user.id
            ):
                try:
                    filebase_s3_client().delete_object(
                        Bucket=os.environ["FILEBASE_BUCKET"],
                        Key=object_key
                    )
                    db.delete(item)
                    db.commit()
                except Exception:
                    db.rollback()
                    warnings.warn(
                        "تعذر تنظيف مرفق رُفع بعد إزالة المنشور؛ "
                        "بقي سجله للمراجعة"
                    )

                raise HTTPException(
                    409,
                    "تغيرت حالة المنشور أثناء رفع المرفق"
                )

            item.storage_status = "ready"
            db.commit()

        except HTTPException:
            raise
        except Exception:
            db.rollback()
            warnings.warn(
                "تم رفع ملف مجتمع لكن تعذر اعتماد سجله؛ "
                "بقي بحالة uploading"
            )
            raise HTTPException(
                503,
                "تم رفع الملف لكن تعذر اعتماد المرفق؛ "
                "يحتاج إلى مراجعة إدارية"
            )

        return community_attachment_payload(item)

    finally:
        release_community_attachment_lock(lock_connection, lock_key)


@app.get("/api/community/posts/{post_id}/attachments")
def list_community_post_attachments(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role not in (
        UserRole.LAWYER,
        UserRole.TRAINEE,
        UserRole.CLIENT,
        UserRole.ADMIN
    ):
        raise HTTPException(403, "لا تملك صلاحية الاطلاع على مرفقات المجتمع")
    get_visible_community_post(db, post_id)

    items = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.post_id == post_id,
        CommunityPostAttachment.storage_status == "ready"
    ).order_by(CommunityPostAttachment.created_at.asc()).all()

    return {
        "attachments": [
            community_attachment_payload(item) for item in items
        ]
    }


@app.get("/api/community/attachments/{attachment_id}")
def download_community_attachment(
    attachment_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role not in (
        UserRole.LAWYER,
        UserRole.TRAINEE,
        UserRole.CLIENT,
        UserRole.ADMIN
    ):
        raise HTTPException(403, "لا تملك صلاحية الاطلاع على مرفقات المجتمع")

    item = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.id == attachment_id
    ).first()

    if not item or item.storage_status != "ready":
        raise HTTPException(404, "المرفق غير موجود أو غير جاهز")

    get_visible_community_post(db, item.post_id)

    try:
        result = filebase_s3_client().get_object(
            Bucket=os.environ["FILEBASE_BUCKET"],
            Key=item.object_key
        )
        try:
            content = result["Body"].read(ATTACHMENT_MAX_BYTES + 1)
        finally:
            result["Body"].close()

        if len(content) > ATTACHMENT_MAX_BYTES:
            raise HTTPException(502, "حجم الملف المخزن غير صالح")

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(502, "تعذر استرجاع المرفق من التخزين")

    filename = quote(item.original_filename)

    return Response(
        content=content,
        media_type=item.content_type,
        headers={
            "Content-Disposition": f"attachment; filename*=UTF-8''{filename}",
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "private, no-store",
        }
    )


@app.delete("/api/community/attachments/{attachment_id}")
def delete_community_attachment(
    attachment_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    initial_item = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.id == attachment_id
    ).first()

    if not initial_item:
        raise HTTPException(404, "المرفق غير موجود")

    post_id = initial_item.post_id
    lock_connection = None
    lock_key = None

    try:
        lock_connection, lock_key = acquire_community_attachment_lock(post_id)

        item = db.query(CommunityPostAttachment).filter(
            CommunityPostAttachment.id == attachment_id,
            CommunityPostAttachment.post_id == post_id
        ).with_for_update().first()

        if not item:
            raise HTTPException(404, "المرفق غير موجود")

        if item.storage_status != "ready":
            raise HTTPException(409, "لا يمكن حذف مرفق ما زال قيد الرفع")

        post = db.query(CommunityPost).filter(
            CommunityPost.id == post_id
        ).first()

        if not post:
            raise HTTPException(404, "المنشور غير موجود")

        is_admin = current_user.role == UserRole.ADMIN
        is_owner = (
            current_user.role == UserRole.LAWYER
            and post.author_id == current_user.id
        )

        if not (is_admin or is_owner):
            raise HTTPException(403, "لا تملك صلاحية حذف هذا المرفق")

        try:
            filebase_s3_client().delete_object(
                Bucket=os.environ["FILEBASE_BUCKET"],
                Key=item.object_key
            )
        except Exception:
            raise HTTPException(
                502,
                "تعذر حذف الملف من التخزين، لم يُحذف سجله"
            )

        db.delete(item)
        db.commit()

        return {"message": "تم حذف المرفق بنجاح"}

    finally:
        release_community_attachment_lock(lock_connection, lock_key)


@app.get("/api/community/posts")
def list_community_posts(
    q: str = Query("", max_length=150),
    category: str = Query("", max_length=80),
    tag: str = Query("", max_length=40),
    author_id: Optional[str] = Query(None, max_length=100),
    sort: str = Query("latest"),
    limit: int = Query(20, ge=1, le=50),
    offset: int = Query(0, ge=0),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)

    if sort not in ("latest", "popular"):
        raise HTTPException(400, "ترتيب المنشورات غير صالح")

    query = db.query(CommunityPost).filter(
        CommunityPost.status == "published"
    )

    if q.strip():
        term = f"%{q.strip()}%"
        query = query.filter(
            (CommunityPost.title.ilike(term)) |
            (CommunityPost.body.ilike(term)) |
            (CommunityPost.legal_question.ilike(term)) |
            (CommunityPost.tags.ilike(term))
        )

    if category.strip():
        query = query.filter(CommunityPost.category == category.strip())

    if tag.strip():
        query = query.filter(CommunityPost.tags.ilike(f"%{tag.strip()}%"))

    if author_id:
        query = query.filter(CommunityPost.author_id == author_id)

    total = query.count()

    if sort == "latest":
        posts = query.order_by(
            CommunityPost.created_at.desc()
        ).offset(offset).limit(limit).all()
    else:
        reaction_counts = db.query(
            CommunityReaction.post_id.label("post_id"),
            func.count(CommunityReaction.id).label("reaction_count")
        ).group_by(CommunityReaction.post_id).subquery()

        posts = query.outerjoin(
            reaction_counts,
            CommunityPost.id == reaction_counts.c.post_id
        ).order_by(
            func.coalesce(reaction_counts.c.reaction_count, 0).desc(),
            CommunityPost.created_at.desc()
        ).offset(offset).limit(limit).all()

    return {
        "posts": [
            serialize_community_post(post, db, current_user)
            for post in posts
        ],
        "total": total,
        "limit": limit,
        "offset": offset
    }


@app.post("/api/community/posts")
def create_community_post(
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "نشر القضايا متاح للمحامين فقط")

    title = data.get("title")
    body = data.get("body")
    category = data.get("category")
    question = data.get("legal_question")
    tags = data.get("tags", [])

    if not isinstance(title, str) or not title.strip() or len(title.strip()) > 250:
        raise HTTPException(400, "عنوان المنشور مطلوب وبحد أقصى 250 حرفاً")

    if not isinstance(body, str) or not body.strip() or len(body.strip()) > 20000:
        raise HTTPException(400, "محتوى المنشور مطلوب وبحد أقصى 20000 حرف")

    allowed_categories = {
        "مدنية", "جنائية", "تجارية", "أسرية",
        "إدارية", "عمالية", "دستورية", "أخرى"
    }

    if not isinstance(category, str) or category not in allowed_categories:
        raise HTTPException(400, "نوع القضية غير صالح")

    if question is not None and (
        not isinstance(question, str) or len(question) > 5000
    ):
        raise HTTPException(400, "السؤال القانوني غير صالح")

    if not isinstance(tags, list) or len(tags) > 15:
        raise HTTPException(400, "قائمة الوسوم غير صالحة")

    clean_tags = []
    for tag in tags:
        if not isinstance(tag, str) or len(tag.strip()) > 40:
            raise HTTPException(400, "أحد الوسوم غير صالح")
        if tag.strip():
            clean_tags.append(tag.strip())

    post = CommunityPost(
        author_id=current_user.id,
        title=title.strip(),
        body=body.strip(),
        category=category,
        legal_question=question.strip() if question else None,
        tags=json.dumps(clean_tags, ensure_ascii=False),
        status="published"
    )

    db.add(post)
    db.commit()
    db.refresh(post)

    return {
        "message": "تم نشر الموضوع القانوني",
        "post": serialize_community_post(post, db, current_user)
    }


@app.get("/api/community/posts/{post_id}")
def get_community_post(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    post = get_visible_community_post(db, post_id)
    return serialize_community_post(post, db, current_user)


@app.post("/api/community/posts/{post_id}/view")
def record_community_post_view(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    post = get_visible_community_post(db, post_id)

    if post.author_id != current_user.id:
        statement = pg_insert(CommunityPostView).values(
            id=str(uuid.uuid4()),
            post_id=post_id,
            user_id=current_user.id,
            created_at=datetime.datetime.now(timezone.utc)
        ).on_conflict_do_nothing(
            index_elements=["post_id", "user_id"]
        )
        db.execute(statement)
        db.commit()

    views_count = db.query(CommunityPostView).filter(
        CommunityPostView.post_id == post_id
    ).count()

    return {"views_count": views_count}


def acquire_community_attachment_lock(post_id):
    """قفل مستقل ومتوافق مع قفل عمليات رفع مرفقات المنشور."""
    connection = engine.connect()
    lock_key = f"legalnet-community-attachments:{post_id}"
    acquired = False

    try:
        connection.execute(
            text("SELECT pg_advisory_lock(hashtextextended(:lock_key, 0))"),
            {"lock_key": lock_key}
        )
        acquired = True
        connection.commit()
        return connection, lock_key

    except Exception:
        if acquired:
            try:
                connection.execute(
                    text("SELECT pg_advisory_unlock(hashtextextended(:lock_key, 0))"),
                    {"lock_key": lock_key}
                )
                connection.commit()
            except Exception:
                connection.invalidate()
        connection.close()
        raise


def release_community_attachment_lock(connection, lock_key):
    if connection is None:
        return

    try:
        connection.execute(
            text("SELECT pg_advisory_unlock(hashtextextended(:lock_key, 0))"),
            {"lock_key": lock_key}
        )
        connection.commit()
    except Exception:
        warnings.warn("تعذر تحرير قفل مرفقات المجتمع؛ سيتم إبطال الاتصال")
        connection.invalidate()
    finally:
        connection.close()


def cleanup_community_post_attachments(db, post_id):
    """تنظيف المرفقات بعد انتظار انتهاء أي عملية رفع على المنشور."""
    lock_connection = None
    lock_key = None

    try:
        lock_connection, lock_key = acquire_community_attachment_lock(post_id)

        items = db.query(CommunityPostAttachment).filter(
            CommunityPostAttachment.post_id == post_id
        ).all()

        failed = 0
        now = datetime.datetime.now(timezone.utc)

        for item in items:
            if item.storage_status == "uploading":
                created_at = item.created_at

                if created_at is not None:
                    if created_at.tzinfo is None:
                        created_at = created_at.replace(tzinfo=timezone.utc)

                    age_seconds = (now - created_at).total_seconds()

                    if age_seconds < 900:
                        failed += 1
                        continue

            try:
                filebase_s3_client().delete_object(
                    Bucket=os.environ["FILEBASE_BUCKET"],
                    Key=item.object_key
                )

                db.delete(item)
                db.commit()

            except Exception:
                db.rollback()
                failed += 1
                warnings.warn(
                    "تعذر تنظيف أحد مرفقات المجتمع؛ بقي سجله للمحاولة لاحقاً"
                )

        return failed

    finally:
        release_community_attachment_lock(lock_connection, lock_key)


@app.post("/admin/community/attachments/{attachment_id}/retry-cleanup")
def admin_retry_stuck_community_attachment(
    attachment_id: str,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    initial_item = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.id == attachment_id
    ).first()

    if not initial_item:
        raise HTTPException(404, "سجل المرفق غير موجود")

    post_id = initial_item.post_id
    lock_connection = None
    lock_key = None

    try:
        lock_connection, lock_key = acquire_community_attachment_lock(post_id)

        item = db.query(CommunityPostAttachment).filter(
            CommunityPostAttachment.id == attachment_id,
            CommunityPostAttachment.post_id == post_id
        ).with_for_update().first()

        if not item:
            raise HTTPException(404, "سجل المرفق غير موجود")

        if item.storage_status != "uploading":
            raise HTTPException(409, "المرفق ليس في حالة رفع معلّق")

        if item.created_at is None:
            raise HTTPException(
                409,
                "تاريخ بدء الرفع غير متاح؛ يلزم فحص يدوي"
            )

        created_at = item.created_at
        if created_at.tzinfo is None:
            created_at = created_at.replace(tzinfo=timezone.utc)

        age_seconds = (
            datetime.datetime.now(timezone.utc) - created_at
        ).total_seconds()

        if age_seconds < 900:
            raise HTTPException(
                409,
                "يجب مرور 15 دقيقة على الأقل قبل إعادة التنظيف"
            )

        try:
            filebase_s3_client().delete_object(
                Bucket=os.environ["FILEBASE_BUCKET"],
                Key=item.object_key
            )
        except Exception:
            raise HTTPException(
                502,
                "تعذر حذف الملف من التخزين؛ بقي السجل لإعادة المحاولة"
            )

        db.delete(item)
        db.commit()

        return {
            "message": "تم تنظيف المرفق العالق",
            "attachment_id": attachment_id
        }

    finally:
        release_community_attachment_lock(lock_connection, lock_key)


@app.post("/admin/community/posts/{post_id}/attachments/retry-cleanup")
def admin_retry_community_attachment_cleanup(
    post_id: str,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    post = db.query(CommunityPost).filter(
        CommunityPost.id == post_id
    ).first()

    if not post:
        raise HTTPException(404, "المنشور غير موجود")

    if post.status != "removed":
        raise HTTPException(
            409,
            "إعادة التنظيف متاحة للمنشورات المحذوفة فقط"
        )

    remaining_before = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.post_id == post_id
    ).count()

    failed = cleanup_community_post_attachments(db, post_id)

    remaining_after = db.query(CommunityPostAttachment).filter(
        CommunityPostAttachment.post_id == post_id
    ).count()

    return {
        "message": "اكتملت محاولة تنظيف مرفقات المنشور",
        "attempted": remaining_before,
        "deleted": remaining_before - remaining_after,
        "remaining": remaining_after,
        "failed": failed
    }


@app.delete("/api/community/posts/{post_id}")
def delete_community_post(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role not in (
        UserRole.LAWYER,
        UserRole.ADMIN
    ):
        raise HTTPException(403, "لا تملك صلاحية إدارة منشورات المجتمع")
    post = db.query(CommunityPost).filter(
        CommunityPost.id == post_id,
        CommunityPost.status == "published"
    ).with_for_update().first()

    if not post:
        raise HTTPException(404, "المنشور غير موجود أو غير متاح")

    if post.author_id != current_user.id and current_user.role != UserRole.ADMIN:
        raise HTTPException(403, "لا تملك صلاحية حذف هذا المنشور")

    post.status = "removed"
    db.query(CommunityComment).filter(
        CommunityComment.post_id == post_id
    ).update({"status": "removed"}, synchronize_session=False)
    db.commit()

    failed_attachments = cleanup_community_post_attachments(db, post_id)

    return {
        "message": "تم حذف المنشور",
        "pending_attachment_cleanup": failed_attachments
    }


@app.get("/api/community/posts/{post_id}/comments")
def list_community_comments(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    get_visible_community_post(db, post_id)

    comments = db.query(CommunityComment).filter(
        CommunityComment.post_id == post_id,
        CommunityComment.status == "published"
    ).order_by(CommunityComment.created_at.asc()).all()

    result = []
    for comment in comments:
        author = db.query(User).filter(User.id == comment.author_id).first()
        profile = None
        if author and author.role == UserRole.LAWYER:
            profile = author.lawyer_profile
        elif author and author.role == UserRole.TRAINEE:
            profile = author.trainee_profile

        result.append({
            "id": comment.id,
            "post_id": comment.post_id,
            "parent_id": comment.parent_id,
            "body": comment.body,
            "created_at": comment.created_at,
            "author": {
                "id": author.id,
                "full_name": author.full_name,
                "role": author.role.value,
                "profile_image": profile.profile_image if profile else None
            } if author else None
        })

    return {"comments": result}


@app.post("/api/community/posts/{post_id}/comments")
def create_community_comment(
    post_id: str,
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    get_visible_community_post(db, post_id)

    body = data.get("body")
    parent_id = data.get("parent_id")

    if not isinstance(body, str) or not body.strip() or len(body.strip()) > 10000:
        raise HTTPException(400, "نص التعليق مطلوب وبحد أقصى 10000 حرف")

    parent = None
    if parent_id is not None:
        if not isinstance(parent_id, str):
            raise HTTPException(400, "معرّف التعليق الأصلي غير صالح")

        parent = db.query(CommunityComment).filter(
            CommunityComment.id == parent_id,
            CommunityComment.post_id == post_id,
            CommunityComment.status == "published"
        ).first()

        if not parent:
            raise HTTPException(404, "التعليق الأصلي غير موجود في هذا المنشور")

    comment = CommunityComment(
        post_id=post_id,
        author_id=current_user.id,
        parent_id=parent_id,
        body=body.strip(),
        status="published"
    )

    db.add(comment)
    db.commit()
    db.refresh(comment)

    post_author_id = db.query(CommunityPost.author_id).filter(
        CommunityPost.id == post_id
    ).scalar()

    recipients = {}

    if parent is not None and parent.author_id != current_user.id:
        recipients[parent.author_id] = (
            "رد جديد على تعليقك",
            f"رد {current_user.full_name} على تعليقك."
        )

    if (
        post_author_id
        and post_author_id != current_user.id
        and post_author_id not in recipients
    ):
        if parent is None:
            recipients[post_author_id] = (
                "تعليق جديد على منشورك",
                f"أضاف {current_user.full_name} تعليقاً على منشورك."
            )
        else:
            recipients[post_author_id] = (
                "مناقشة جديدة على منشورك",
                f"أضاف {current_user.full_name} رداً في مناقشة منشورك."
            )

    for recipient_id, (notif_title, notif_content) in recipients.items():
        try:
            send_notification_to_user(
                recipient_id,
                notif_title,
                notif_content,
                notification_type=(
                    "community_reply" if parent is not None
                    and recipient_id == parent.author_id
                    else "community_comment"
                ),
                target_type="community_comment",
                target_id=comment.id,
                dedupe_key=f"community_comment:{comment.id}:{recipient_id}"
            )
        except Exception:
            warnings.warn("تعذر إرسال إشعار تعليق المجتمع")

    comments_count = db.query(CommunityComment).filter(
        CommunityComment.post_id == post_id,
        CommunityComment.status == "published"
    ).count()

    return {
        "message": "تم إضافة التعليق",
        "comments_count": comments_count,
        "comment": {
            "id": comment.id,
            "post_id": comment.post_id,
            "parent_id": comment.parent_id,
            "body": comment.body,
            "created_at": comment.created_at
        }
    }


@app.delete("/api/community/comments/{comment_id}")
def delete_community_comment(
    comment_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role not in (
        UserRole.LAWYER,
        UserRole.TRAINEE,
        UserRole.CLIENT,
        UserRole.ADMIN
    ):
        raise HTTPException(403, "لا تملك صلاحية إدارة تعليقات المجتمع")

    comment = db.query(CommunityComment).filter(
        CommunityComment.id == comment_id,
        CommunityComment.status == "published"
    ).first()

    if not comment:
        raise HTTPException(404, "التعليق غير موجود")

    if comment.author_id != current_user.id and current_user.role != UserRole.ADMIN:
        raise HTTPException(403, "لا تملك صلاحية حذف هذا التعليق")

    # إخفاء التعليق وجميع الردود المتفرعة منه
    pending_ids = [comment.id]
    removed_ids = set()

    while pending_ids:
        batch_ids = [
            item_id for item_id in pending_ids
            if item_id not in removed_ids
        ]
        pending_ids = []

        if not batch_ids:
            break

        removed_ids.update(batch_ids)

        child_ids = [
            row[0] for row in db.query(CommunityComment.id).filter(
                CommunityComment.parent_id.in_(batch_ids),
                CommunityComment.status == "published"
            ).all()
        ]

        pending_ids.extend(child_ids)

    db.query(CommunityComment).filter(
        CommunityComment.id.in_(removed_ids)
    ).update(
        {"status": "removed"},
        synchronize_session=False
    )

    db.commit()

    return {"message": "تم حذف التعليق والردود التابعة له"}


@app.post("/api/community/posts/{post_id}/reaction")
def toggle_community_reaction(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    get_visible_community_post(db, post_id)

    reaction = db.query(CommunityReaction).filter(
        CommunityReaction.post_id == post_id,
        CommunityReaction.user_id == current_user.id
    ).first()

    if reaction:
        db.delete(reaction)
        db.commit()
        reactions_count = db.query(CommunityReaction).filter(
            CommunityReaction.post_id == post_id
        ).count()
        return {
            "reacted": False,
            "is_liked": False,
            "reactions_count": reactions_count,
            "message": "تم إلغاء التفاعل"
        }

    new_reaction = CommunityReaction(
        post_id=post_id,
        user_id=current_user.id,
        reaction_type="like"
    )
    db.add(new_reaction)
    db.commit()
    db.refresh(new_reaction)

    post = db.query(CommunityPost).filter(
        CommunityPost.id == post_id
    ).first()

    if post and post.author_id != current_user.id:
        try:
            send_notification_to_user(
                post.author_id,
                "إعجاب جديد بمنشورك",
                f"أعجب {current_user.full_name} بمنشورك.",
                notification_type="community_like",
                target_type="community_post",
                target_id=post_id,
                dedupe_key=f"community_like:{new_reaction.id}"
            )
        except Exception:
            warnings.warn("تعذر إرسال إشعار الإعجاب")

    reactions_count = db.query(CommunityReaction).filter(
        CommunityReaction.post_id == post_id
    ).count()

    return {
        "reacted": True,
        "is_liked": True,
        "reactions_count": reactions_count,
        "message": "تم تسجيل التفاعل"
    }


@app.post("/api/community/posts/{post_id}/bookmark")
def bookmark_community_post(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)
    get_visible_community_post(db, post_id)

    existing = db.query(CommunityBookmark).filter(
        CommunityBookmark.post_id == post_id,
        CommunityBookmark.user_id == current_user.id
    ).first()

    if existing:
        return {"message": "المنشور محفوظ بالفعل"}

    db.add(CommunityBookmark(
        post_id=post_id,
        user_id=current_user.id
    ))
    db.commit()

    return {"message": "تم حفظ المنشور"}


@app.delete("/api/community/posts/{post_id}/bookmark")
def remove_community_bookmark(
    post_id: str,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)

    bookmark = db.query(CommunityBookmark).filter(
        CommunityBookmark.post_id == post_id,
        CommunityBookmark.user_id == current_user.id
    ).first()

    if not bookmark:
        raise HTTPException(404, "المنشور غير موجود في المحفوظات")

    db.delete(bookmark)
    db.commit()

    return {"message": "تمت إزالة المنشور من المحفوظات"}


@app.get("/api/community/bookmarks")
def list_community_bookmarks(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)

    bookmarks = db.query(CommunityBookmark).filter(
        CommunityBookmark.user_id == current_user.id
    ).order_by(CommunityBookmark.created_at.desc()).all()

    posts = []
    for bookmark in bookmarks:
        post = db.query(CommunityPost).filter(
            CommunityPost.id == bookmark.post_id,
            CommunityPost.status == "published"
        ).first()
        if post:
            posts.append(serialize_community_post(post, db, current_user))

    return {"posts": posts, "count": len(posts)}


@app.post("/api/community/reports")
def report_community_content(
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    require_community_member(current_user)

    target_type = data.get("target_type")
    target_id = data.get("target_id")
    reason = data.get("reason")

    if target_type not in ("post", "comment"):
        raise HTTPException(400, "نوع المحتوى المبلغ عنه غير صالح")

    if not isinstance(target_id, str) or not target_id:
        raise HTTPException(400, "معرّف المحتوى مطلوب")

    if not isinstance(reason, str) or not reason.strip() or len(reason.strip()) > 2000:
        raise HTTPException(400, "سبب الإبلاغ مطلوب وبحد أقصى 2000 حرف")

    if target_type == "post":
        target = db.query(CommunityPost).filter(
            CommunityPost.id == target_id,
            CommunityPost.status == "published"
        ).first()
    else:
        target = db.query(CommunityComment).filter(
            CommunityComment.id == target_id,
            CommunityComment.status == "published"
        ).first()

        if target:
            parent_post = db.query(CommunityPost).filter(
                CommunityPost.id == target.post_id,
                CommunityPost.status == "published"
            ).first()

            if not parent_post:
                target = None

    if not target:
        raise HTTPException(404, "المحتوى غير موجود أو غير متاح")

    report = CommunityReport(
        reporter_id=current_user.id,
        target_type=target_type,
        target_id=target_id,
        reason=reason.strip(),
        status="pending"
    )

    db.add(report)

    try:
        db.commit()
    except IntegrityError:
        db.rollback()

        duplicate = db.query(CommunityReport).filter(
            CommunityReport.reporter_id == current_user.id,
            CommunityReport.target_type == target_type,
            CommunityReport.target_id == target_id
        ).first()

        if duplicate:
            raise HTTPException(409, "سبق أن أبلغت عن هذا المحتوى")

        raise

    return {"message": "تم إرسال البلاغ إلى إدارة المنصة"}




# ============================================================
# LegalNet: Admin Community Moderation
# ============================================================

@app.get("/admin/community/reports")
def admin_list_community_reports(
    status: str = Query("pending"),
    limit: int = Query(50, ge=1, le=100),
    offset: int = Query(0, ge=0),
    current_user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    allowed_statuses = ("pending", "dismissed", "action_taken", "all")
    if status not in allowed_statuses:
        raise HTTPException(400, "حالة البلاغ غير صالحة")

    query = db.query(CommunityReport)

    if status != "all":
        query = query.filter(CommunityReport.status == status)

    total = query.count()

    reports = query.order_by(
        CommunityReport.created_at.desc()
    ).offset(offset).limit(limit).all()

    result = []

    for report in reports:
        reporter = db.query(User).filter(
            User.id == report.reporter_id
        ).first()

        target = None

        if report.target_type == "post":
            target = db.query(CommunityPost).filter(
                CommunityPost.id == report.target_id
            ).first()
        elif report.target_type == "comment":
            target = db.query(CommunityComment).filter(
                CommunityComment.id == report.target_id
            ).first()

        reviewer = None
        if report.reviewed_by:
            reviewer = db.query(User).filter(
                User.id == report.reviewed_by
            ).first()

        result.append({
            "id": report.id,
            "target_type": report.target_type,
            "target_id": report.target_id,
            "reason": report.reason,
            "status": report.status,
            "created_at": report.created_at,
            "reporter": {
                "id": reporter.id,
                "full_name": reporter.full_name
            } if reporter else None,
            "target": {
                "id": target.id,
                "content": (
                    target.title
                    if report.target_type == "post"
                    else target.body
                ),
                "status": target.status
            } if target else None,
            "reviewed_by": {
                "id": reviewer.id,
                "full_name": reviewer.full_name
            } if reviewer else None,
            "reviewed_at": report.reviewed_at,
            "resolution": report.resolution
        })

    return {
        "reports": result,
        "total": total,
        "limit": limit,
        "offset": offset
    }


@app.post("/admin/community/reports/{report_id}/review")
def admin_review_community_report(
    report_id: str,
    data: dict,
    current_user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    action = data.get("action")
    resolution = data.get("resolution", "")

    if action not in ("dismiss", "remove"):
        raise HTTPException(400, "قرار المراجعة غير صالح")

    if not isinstance(resolution, str) or len(resolution.strip()) > 2000:
        raise HTTPException(400, "تفاصيل القرار يجب ألا تتجاوز 2000 حرف")

    report = db.query(CommunityReport).filter(
        CommunityReport.id == report_id
    ).with_for_update().first()

    if not report:
        raise HTTPException(404, "البلاغ غير موجود")

    if report.status != "pending":
        raise HTTPException(409, "سبق أن تمت مراجعة هذا البلاغ")

    cleanup_post_id = None

    if action == "remove":
        if report.target_type == "post":
            target = db.query(CommunityPost).filter(
                CommunityPost.id == report.target_id
            ).with_for_update().first()

            if not target:
                raise HTTPException(404, "المنشور المبلّغ عنه غير موجود")

            target.status = "removed"
            cleanup_post_id = target.id

            db.query(CommunityComment).filter(
                CommunityComment.post_id == target.id
            ).update(
                {"status": "removed"},
                synchronize_session=False
            )

        elif report.target_type == "comment":
            target = db.query(CommunityComment).filter(
                CommunityComment.id == report.target_id
            ).with_for_update().first()

            if not target:
                raise HTTPException(404, "التعليق المبلّغ عنه غير موجود")

            pending_ids = [target.id]
            removed_ids = set()

            while pending_ids:
                batch_ids = [
                    item_id for item_id in pending_ids
                    if item_id not in removed_ids
                ]
                pending_ids = []

                if not batch_ids:
                    break

                removed_ids.update(batch_ids)

                child_ids = [
                    row[0] for row in db.query(
                        CommunityComment.id
                    ).filter(
                        CommunityComment.parent_id.in_(batch_ids),
                        CommunityComment.status == "published"
                    ).all()
                ]

                pending_ids.extend(child_ids)

            db.query(CommunityComment).filter(
                CommunityComment.id.in_(removed_ids)
            ).update(
                {"status": "removed"},
                synchronize_session=False
            )

        else:
            raise HTTPException(400, "نوع المحتوى في البلاغ غير صالح")

        report.status = "action_taken"
        default_resolution = "تمت إزالة المحتوى المخالف"

    else:
        report.status = "dismissed"
        default_resolution = "تم رفض البلاغ بعد المراجعة"

    report.reviewed_by = current_user.id
    report.reviewed_at = datetime.datetime.now(timezone.utc)
    report.resolution = resolution.strip() or default_resolution

    db.commit()

    failed_attachments = 0
    if cleanup_post_id:
        failed_attachments = cleanup_community_post_attachments(
            db, cleanup_post_id
        )

    return {
        "message": (
            "تمت إزالة المحتوى وتسجيل قرار المراجعة"
            if action == "remove"
            else "تم رفض البلاغ وتسجيل قرار المراجعة"
        ),
        "report_id": report.id,
        "status": report.status,
        "resolution": report.resolution,
        "pending_attachment_cleanup": failed_attachments
    }


# 15. الشكاوى والإشعارات
# ============================================================
@app.post("/complaints")
def create_complaint(data: dict, current_user=Depends(get_current_user), db=Depends(get_db)):
    comp = Complaint(user_id=current_user.id, subject=data["subject"], message=data["message"])
    db.add(comp); db.commit()
    return {"msg": "تم إرسال الشكوى", "id": comp.id}

@app.get("/notifications")
def get_notifications(current_user=Depends(get_current_user), db=Depends(get_db)):
    notifs = db.query(UserNotification).filter(
        UserNotification.user_id == current_user.id
    ).order_by(
        UserNotification.created_at.desc()
    ).limit(50).all()

    return [{
        "id": n.id,
        "title": n.title,
        "content": n.content,
        "is_read": n.is_read,
        "created_at": n.created_at,
        "notification_type": n.notification_type,
        "target_type": n.target_type,
        "target_id": n.target_id
    } for n in notifs]


@app.get("/notifications/unread-count")
def get_unread_notification_count(
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    count = db.query(UserNotification).filter(
        UserNotification.user_id == current_user.id,
        UserNotification.is_read == 0
    ).count()
    return {"unread_count": count}


@app.put("/notifications/{notif_id}/read")
def mark_notification_read(notif_id: str, current_user=Depends(get_current_user), db=Depends(get_db)):
    notif = db.query(UserNotification).filter(
        UserNotification.id == notif_id,
        UserNotification.user_id == current_user.id
    ).first()
    if not notif:
        raise HTTPException(404, "الإشعار غير موجود")
    notif.is_read = 1
    db.commit()
    return {"msg": "تم تحديث الحالة"}


@app.put("/notifications/read-all")
def mark_all_notifications_read(
    current_user=Depends(get_current_user),
    db=Depends(get_db)
):
    updated = db.query(UserNotification).filter(
        UserNotification.user_id == current_user.id,
        UserNotification.is_read == 0
    ).update(
        {"is_read": 1},
        synchronize_session=False
    )
    db.commit()
    return {"msg": "تم تعليم الإشعارات كمقروءة", "updated_count": updated}


@app.post("/users/me/documents/upload")
async def upload_my_document(
    doc_type: str = Form(...),
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    allowed = {
        UserRole.LAWYER: {
            "university_cert": DocumentType.UNIVERSITY_CERT,
            "bar_card": DocumentType.BAR_CARD
        },
        UserRole.TRAINEE: {
            "university_cert": DocumentType.UNIVERSITY_CERT,
            "bar_card": DocumentType.BAR_CARD
        }
    }

    user_documents = allowed.get(current_user.role)
    if not user_documents:
        raise HTTPException(403, "رفع المستندات غير متاح لهذا النوع من الحسابات")

    document_type = user_documents.get(doc_type)
    if not document_type:
        raise HTTPException(400, "نوع المستند غير مسموح لهذا الحساب")

    if doc_type == "bar_card" and current_user.role == UserRole.TRAINEE:
        trainee = db.query(Trainee).filter(
            Trainee.user_id == current_user.id
        ).first()

        if not trainee:
            raise HTTPException(404, "ملف المتدرب غير موجود")

        if trainee.training_status != TrainingStatus.COMPLETED:
            raise HTTPException(
                400,
                "لا يمكنك إرسال البطاقة النقابية قبل إكمال التدريب"
            )

    latest = db.query(UserDocument).filter(
        UserDocument.user_id == current_user.id,
        UserDocument.doc_type == document_type
    ).order_by(
        UserDocument.uploaded_at.desc(),
        UserDocument.id.desc()
    ).first()

    if latest and latest.is_approved != -1:
        raise HTTPException(
            409,
            "لا يمكن إعادة رفع المستند قبل رفض النسخة الحالية"
        )

    saved_path = None

    try:
        content = await file.read(5 * 1024 * 1024 + 1)

        if not content:
            raise HTTPException(400, "الملف فارغ")

        if len(content) > 5 * 1024 * 1024:
            raise HTTPException(413, "حجم الملف يتجاوز 5 ميغابايت")

        if content.startswith(b"%PDF-"):
            if not has_pdf_markers(content):
                raise HTTPException(400, "ملف PDF لا يحتوي على مؤشرات الصيغة الأساسية")

            extension = "pdf"
        else:
            try:
                with Image.open(BytesIO(content)) as image:
                    image.verify()

                with Image.open(BytesIO(content)) as image:
                    if image.format == "JPEG":
                        extension = "jpg"
                    elif image.format == "PNG":
                        extension = "png"
                    else:
                        raise HTTPException(400, "يسمح فقط بصور JPEG وPNG")
            except HTTPException:
                raise
            except Exception:
                raise HTTPException(400, "محتوى الملف غير صالح أو غير مدعوم")

        original_name = os.path.basename(file.filename or "").strip()
        if not original_name:
            original_name = f"document.{extension}"

        saved_path = os.path.join(
            "uploads",
            f"{uuid.uuid4()}.{extension}"
        )

        with open(saved_path, "xb") as output:
            output.write(content)

        document = UserDocument(
            user_id=current_user.id,
            doc_type=document_type,
            file_name=original_name,
            file_path=saved_path
        )

        db.add(document)
        db.commit()
        db.refresh(document)

        return {
            "msg": "تم رفع المستند بنجاح، وهو الآن قيد المراجعة",
            "document_id": document.id,
            "doc_type": document.doc_type.value,
            "file_name": document.file_name,
            "is_approved": document.is_approved
        }

    except HTTPException:
        db.rollback()
        if saved_path and os.path.isfile(saved_path):
            os.remove(saved_path)
        raise

    except Exception:
        db.rollback()
        if saved_path and os.path.isfile(saved_path):
            os.remove(saved_path)
        raise HTTPException(500, "تعذر حفظ المستند، حاول مرة أخرى")

    finally:
        await file.close()


# ============================================================
# 16. المشرف (Admin)
# ============================================================
@app.get("/admin/dashboard")
def dashboard(admin=Depends(require_admin), db=Depends(get_db)):
    return {
        "total_users": db.query(User).count(),
        "lawyers": db.query(Lawyer).count(),
        "trainees": db.query(Trainee).count(),
        "clients": db.query(Client).count(),
        "consultations": db.query(Consultation).count(),
        "pending_consultations": db.query(Consultation).filter(Consultation.status == ConsultationStatus.PENDING).count(),
        "pending_trainees": db.query(Trainee).filter(Trainee.training_status == TrainingStatus.PENDING).count(),
        "unverified_users": db.query(User).filter(User.is_verified == 0).count(),
        "complaints": db.query(Complaint).filter(Complaint.status == ComplaintStatus.PENDING).count(),
        "pending_users": db.query(User).filter(User.is_active == 0).count()
    }

@app.get("/admin/users")
def list_users(admin=Depends(require_admin), db=Depends(get_db)):
    return [{"id": u.id, "email": u.email, "name": u.full_name, "role": u.role, "is_verified": u.is_verified, "is_active": u.is_active} for u in db.query(User).all()]

@app.get("/admin/users/{user_id}/documents")
def get_user_documents(user_id: str, admin=Depends(require_admin), db=Depends(get_db)):
    docs = db.query(UserDocument).filter(UserDocument.user_id == user_id).all()
    return [{
        "id": d.id,
        "doc_type": d.doc_type,
        "file_name": d.file_name,
        "uploaded_at": d.uploaded_at,
        "is_approved": d.is_approved,
        "rejection_reason": d.rejection_reason
    } for d in docs]

@app.get("/admin/users/{user_id}/documents/{doc_id}/file")
def download_user_document(
    user_id: str,
    doc_id: str,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    doc = db.query(UserDocument).filter(
        UserDocument.id == doc_id,
        UserDocument.user_id == user_id
    ).first()

    if not doc:
        raise HTTPException(404, "المستند غير موجود")

    uploads_root = os.path.realpath("uploads")
    file_path = os.path.realpath(doc.file_path)

    if os.path.commonpath([uploads_root, file_path]) != uploads_root:
        raise HTTPException(403, "مسار الملف غير مسموح")

    if not os.path.isfile(file_path):
        raise HTTPException(404, "الملف غير موجود على الخادم")

    return FileResponse(
        file_path,
        filename=doc.file_name
    )


@app.post("/admin/promote-trainee/{trainee_user_id}")
def promote_trainee(trainee_user_id: str, admin=Depends(require_admin), db=Depends(get_db)):
    trainee = db.query(Trainee).filter(Trainee.user_id == trainee_user_id).first()
    if not trainee:
        raise HTTPException(404, "المتدرب غير موجود")

    if trainee.training_status != TrainingStatus.COMPLETED:
        raise HTTPException(400, "لا يمكن الترقية قبل إكمال التدريب")

    user = db.query(User).filter(User.id == trainee_user_id).first()
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")

    latest_card = db.query(UserDocument).filter(
        UserDocument.user_id == trainee_user_id,
        UserDocument.doc_type == DocumentType.BAR_CARD
    ).order_by(
        UserDocument.uploaded_at.desc(),
        UserDocument.id.desc()
    ).first()

    if not latest_card or latest_card.is_approved != 1:
        raise HTTPException(
            400,
            "يجب اعتماد أحدث بطاقة نقابية مرفوعة من الإدارة قبل الترقية"
        )

    existing_lawyer = db.query(Lawyer).filter(Lawyer.user_id == user.id).first()

    if not existing_lawyer:
        db.add(Lawyer(
            user_id=user.id,
            city=trainee.city or "غير محدد",
            country=trainee.country or "غير محدد",
            phone=trainee.phone,
            profile_image=trainee.profile_image,
            years_experience=0,
            specialties=trainee.study_specialty or "",
            bio="تمت الترقية من متدرب"
        ))

    user.role = UserRole.LAWYER
    db.commit()

    return {
        "msg": f"تم ترقية {user.full_name} إلى محامٍ بنجاح",
        "user_id": user.id,
        "role": "lawyer",
        "training_record_preserved": True
    }

@app.post("/admin/users/{user_id}/documents/{doc_id}/review")
def review_user_document(user_id: str, doc_id: str, data: dict, admin=Depends(require_admin), db=Depends(get_db)):
    doc = db.query(UserDocument).filter(
        UserDocument.id == doc_id,
        UserDocument.user_id == user_id
    ).first()

    if not doc:
        raise HTTPException(404, "المستند غير موجود")

    approve = data.get("approve")
    if not isinstance(approve, bool):
        raise HTTPException(400, "قرار المراجعة غير صحيح")

    reason = None
    promoted = False

    if approve and doc.doc_type == DocumentType.BAR_CARD:
        latest_card = db.query(UserDocument).filter(
            UserDocument.user_id == user_id,
            UserDocument.doc_type == DocumentType.BAR_CARD
        ).order_by(
            UserDocument.uploaded_at.desc(),
            UserDocument.id.desc()
        ).first()

        if not latest_card or latest_card.id != doc.id:
            raise HTTPException(
                409,
                "هذه ليست أحدث بطاقة نقابية مرفوعة؛ راجع أحدث مستند."
            )

    if approve:
        if doc.doc_type == DocumentType.BAR_CARD:
            trainee = db.query(Trainee).filter(Trainee.user_id == user_id).first()
            user = db.query(User).filter(User.id == user_id).first()

            if trainee and user and user.role == UserRole.TRAINEE:
                if trainee.training_status != TrainingStatus.COMPLETED:
                    raise HTTPException(
                        409,
                        "لا يمكن اعتماد البطاقة بغرض الترقية قبل إكمال التدريب"
                    )

                lawyer = db.query(Lawyer).filter(Lawyer.user_id == user_id).first()
                if not lawyer:
                    db.add(Lawyer(
                        user_id=user_id,
                        city=trainee.city or "غير محدد",
                        country=trainee.country or "غير محدد",
                        phone=trainee.phone,
                        profile_image=trainee.profile_image,
                        years_experience=0,
                        specialties=trainee.study_specialty or "",
                        bio="تمت الترقية من متدرب"
                    ))

                user.role = UserRole.LAWYER
                promoted = True

        doc.is_approved = 1
        doc.rejection_reason = None

    else:
        reason = data.get("reason")
        if not isinstance(reason, str) or not reason.strip():
            raise HTTPException(400, "سبب الرفض مطلوب")
        if len(reason.strip()) > 1000:
            raise HTTPException(400, "سبب الرفض يجب ألا يتجاوز 1000 حرف")

        doc.is_approved = -1
        doc.rejection_reason = reason.strip()

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise

    return {
        "msg": (
            "تم اعتماد البطاقة وترقية المتدرب إلى محامٍ"
            if promoted else
            ("تم اعتماد المستند" if approve else "تم رفض المستند")
        ),
        "document_id": doc.id,
        "is_approved": doc.is_approved,
        "rejection_reason": doc.rejection_reason,
        "promoted": promoted,
        "user_id": user_id
    }

@app.post("/admin/verify-user")
def verify_user(data: dict, admin=Depends(require_admin), db=Depends(get_db)):
    user = db.query(User).filter(User.id == data["user_id"]).first()
    if not user: raise HTTPException(404, "المستخدم غير موجود")
    user.is_verified = 1 if data["verify"] else 0; db.commit()
    return {"msg": "تم التوثيق" if data["verify"] else "تم رفض التوثيق", "user_id": user.id}

@app.post("/admin/activate-user/{user_id}")
def activate_user(user_id: str, admin=Depends(require_admin), db=Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")

    latest_request = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.user_id == user_id
    ).order_by(AccountDeletionRequest.requested_at.desc()).with_for_update().first()

    if latest_request and latest_request.status in ("pending", "approved_for_erasure"):
        raise HTTPException(
            409,
            "لا يمكن تفعيل الحساب لوجود طلب إغلاق قيد المراجعة أو موافَق عليه"
        )

    if user.is_active == 1:
        return {"msg": "الحساب مفعل بالفعل"}

    user.is_active = 1
    db.commit()

    send_notification_to_user(
        user.id,
        "✅ تم تفعيل حسابك",
        "قام المشرف بتفعيل حسابك. يمكنك الآن تسجيل الدخول والاستفادة من خدمات LegalNet.",
        db
    )
    return {"msg": f"تم تفعيل حساب {user.full_name} بنجاح", "user_id": user.id}


@app.put("/admin/users/{user_id}/toggle")
def toggle_user(user_id: str, admin=Depends(require_admin), db: Session = Depends(get_db)):
    user = db.query(User).filter(User.id == user_id).first()
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")

    if user.is_active:
        user.is_active = 0
    else:
        latest_request = db.query(AccountDeletionRequest).filter(
            AccountDeletionRequest.user_id == user_id
        ).order_by(AccountDeletionRequest.requested_at.desc()).with_for_update().first()

        if latest_request and latest_request.status in ("pending", "approved_for_erasure"):
            raise HTTPException(
                409,
                "لا يمكن تفعيل الحساب لوجود طلب إغلاق قيد المراجعة أو موافَق عليه"
            )
        user.is_active = 1

    db.commit()
    return {"msg": "تم تغيير حالة المستخدم", "is_active": user.is_active}


@app.delete("/admin/users/{user_id}")
def delete_user(user_id: str, admin=Depends(require_admin), db: Session = Depends(get_db)):
    raise HTTPException(
        status_code=409,
        detail="الحذف المباشر متوقف لحماية السجلات. استخدم نظام طلبات إغلاق الحساب."
    )


@app.post("/account/deletion-request")
def request_account_deletion(
    data: dict,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    password = data.get("password")
    reason = data.get("reason")

    if not isinstance(password, str) or not password:
        raise HTTPException(400, "كلمة المرور الحالية مطلوبة")

    if current_user.role == UserRole.ADMIN:
        raise HTTPException(403, "لا يمكن إغلاق حساب الإدارة بهذه الآلية")

    if not pwd_context.verify(password, current_user.hashed_password):
        raise HTTPException(401, "كلمة المرور غير صحيحة")

    if reason is not None and not isinstance(reason, str):
        raise HTTPException(400, "صيغة سبب الطلب غير صحيحة")

    if isinstance(reason, str) and len(reason) > 2000:
        raise HTTPException(400, "سبب الطلب طويل جداً")

    pending = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.user_id == current_user.id,
        AccountDeletionRequest.status == "pending"
    ).first()

    if pending:
        raise HTTPException(409, "لديك طلب إغلاق قيد المراجعة")

    was_active = int(bool(current_user.is_active))

    request = AccountDeletionRequest(
        user_id=current_user.id,
        user_email=current_user.email,
        user_role=str(current_user.role.value),
        reason=reason.strip() if isinstance(reason, str) else None,
        status="pending",
        was_active=was_active
    )

    try:
        db.add(request)
        current_user.is_active = 0
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر تسجيل طلب إغلاق الحساب")

    return {
        "message": "تم تسجيل طلب إغلاق الحساب وتعطيل الدخول",
        "request_id": request.id,
        "status": request.status
    }


@app.get("/admin/account-deletion-requests")
def list_account_deletion_requests(
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    requests = db.query(AccountDeletionRequest).order_by(
        AccountDeletionRequest.requested_at.desc()
    ).limit(200).all()

    return [
        {
            "id": item.id,
            "user_id": item.user_id,
            "email": item.user_email,
            "role": item.user_role,
            "reason": item.reason,
            "status": item.status,
            "requested_at": item.requested_at.isoformat(),
            "reviewed_at": item.reviewed_at.isoformat() if item.reviewed_at else None,
            "review_note": item.review_note
        }
        for item in requests
    ]



def perform_account_erasure(db, user, item):
    """إخفاء هوية الحساب مع المحافظة على السجلات القانونية والمالية."""
    from sqlalchemy import text as sql_text
    from pathlib import Path

    uid = user.id
    files_to_remove = []

    # جمع ملفات المستخدم قبل حذف سجلاتها.
    docs = db.execute(sql_text("""
        SELECT file_path FROM user_documents WHERE user_id=:uid
    """), {"uid": uid}).fetchall()

    files_to_remove.extend(row[0] for row in docs if row[0])

    # حذف مستندات المستخدم ورموز الدخول والربط والإشعارات.
    for table in (
        "user_documents",
        "user_notifications",
        "password_reset_tokens",
        "password_reset_grants",
        "wallet_integration_grants",
        "wallet_link_challenges",
        "user_wallet_addresses",
    ):
        db.execute(
            sql_text(f'DELETE FROM "{table}" WHERE user_id=:uid'),
            {"uid": uid}
        )

    # فصل سجلات النشاط عن الحساب وإزالة تفاصيل التعريف وعنوان IP.
    db.execute(sql_text("""
        UPDATE activity_logs
        SET user_id=NULL, details=NULL, ip=NULL
        WHERE user_id=:uid
    """), {"uid": uid})

    # الحفاظ على المراسلات والشكاوى، مع فصل هوية صاحبها.
    db.execute(sql_text("""
        UPDATE messages SET sender_id=NULL WHERE sender_id=:uid
    """), {"uid": uid})

    db.execute(sql_text("""
        UPDATE complaints SET user_id=NULL WHERE user_id=:uid
    """), {"uid": uid})

    # فصل المواعيد والغرف والدعوات التي تسمح علاقاتها بذلك.
    for table, column in (
        ("appointments", "lawyer_id"),
        ("appointments", "invitee_id"),
        ("meeting_rooms", "lawyer_id"),
        ("room_invitations", "invited_by"),
        ("room_invitations", "invited_user_id"),
        ("invoices", "lawyer_id"),
    ):
        db.execute(
            sql_text(
                f'UPDATE "{table}" SET "{column}"=NULL '
                f'WHERE "{column}"=:uid'
            ),
            {"uid": uid}
        )

    # ملف العميل: فصل الحساب وإزالة بيانات الاتصال الشخصية.
    db.execute(sql_text("""
        UPDATE clients
        SET user_id=NULL, phone=NULL, address=NULL
        WHERE user_id=:uid
    """), {"uid": uid})

    # ملف المحامي: إزالة بيانات الملف الشخصي وصورة الحساب.
    lawyer_images = db.execute(sql_text("""
        SELECT profile_image FROM lawyers WHERE user_id=:uid
    """), {"uid": uid}).fetchall()

    files_to_remove.extend(
        row[0] for row in lawyer_images if row[0]
    )

    db.execute(sql_text("""
        UPDATE lawyers
        SET user_id=NULL, bio=NULL, city=NULL, country=NULL,
            years_experience=NULL, working_hours=NULL,
            specialties=NULL, profile_image=NULL
        WHERE user_id=:uid
    """), {"uid": uid})

    # ملف المتدرب: فصل الحساب مع الاحتفاظ بسجلات التدريب والتقييم.
    db.execute(sql_text("""
        UPDATE trainees
        SET user_id=NULL, city=NULL
        WHERE user_id=:uid
    """), {"uid": uid})

    # إخفاء بيانات طلبات الحذف مع الاحتفاظ بسجل التدقيق.
    db.execute(sql_text("""
        UPDATE account_deletion_requests
        SET user_email=:masked, reason=NULL
        WHERE user_id=:uid
    """), {
        "uid": uid,
        "masked": "erased+" + uid + "@invalid.example"
    })

    # إزالة بيانات الدخول والهوية من سجل المستخدم.
    user.email = None
    user.full_name = None
    user.hashed_password = None
    user.is_active = 0
    user.is_verified = 0

    # لا نحذف السجلات ذات العلاقات غير القابلة للإفراغ:
    # الفواتير والمدفوعات والسحوبات ومراجعات التدريب.

    item.status = "erased"

    # إرجاع الملفات لتنظيفها بعد نجاح المعاملة.
    return files_to_remove


@app.post("/admin/account-deletion-requests/{request_id}/review")
def review_account_deletion_request(
    request_id: str,
    data: dict,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    decision = data.get("decision")
    note = data.get("note")

    if decision not in ("approve", "reject"):
        raise HTTPException(400, "القرار يجب أن يكون approve أو reject")

    if note is not None and not isinstance(note, str):
        raise HTTPException(400, "صيغة الملاحظة غير صحيحة")

    if isinstance(note, str) and len(note) > 2000:
        raise HTTPException(400, "الملاحظة طويلة جداً")

    item = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.id == request_id
    ).with_for_update().first()

    if not item:
        raise HTTPException(404, "طلب الإغلاق غير موجود")

    if item.status != "pending":
        raise HTTPException(409, "تمت مراجعة هذا الطلب مسبقاً")

    user = db.query(User).filter(
        User.id == item.user_id
    ).with_for_update().first()

    if user and user.role == UserRole.ADMIN:
        raise HTTPException(403, "لا يمكن اعتماد إغلاق حساب الإدارة")

    if decision == "reject":
        item.status = "rejected"
        if user:
            user.is_active = item.was_active
    else:
        if not user:
            raise HTTPException(404, "الحساب المرتبط بالطلب غير موجود")

        files_to_remove = perform_account_erasure(db, user, item)

    item.reviewed_by = admin.id
    item.review_note = note.strip() if isinstance(note, str) else None
    item.reviewed_at = datetime.datetime.now(timezone.utc)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذرت معالجة قرار طلب الإغلاق")

    if decision == "approve":
        upload_root = Path("uploads").resolve()
        for raw_path in files_to_remove:
            try:
                candidate = Path(raw_path)
                if not candidate.is_absolute():
                    candidate = Path.cwd() / candidate
                candidate = candidate.resolve()

                if candidate.is_relative_to(upload_root) and candidate.is_file():
                    candidate.unlink()
            except (OSError, ValueError, TypeError):
                pass

    return {
        "message": "تم تسجيل القرار",
        "status": item.status,
        "account_reactivated": bool(
            decision == "reject" and user and user.is_active
        )
    }



@app.post("/admin/account-deletion-requests/{request_id}/cancel-approval")
def cancel_account_deletion_approval(
    request_id: str,
    data: dict,
    admin=Depends(require_admin),
    db: Session = Depends(get_db)
):
    note = data.get("note")

    if not isinstance(note, str) or not note.strip():
        raise HTTPException(400, "يجب كتابة سبب إلغاء الموافقة")

    if len(note.strip()) > 2000:
        raise HTTPException(400, "سبب الإلغاء طويل جداً")

    item = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.id == request_id
    ).with_for_update().first()

    if not item:
        raise HTTPException(404, "طلب الإغلاق غير موجود")

    if item.status != "approved_for_erasure":
        raise HTTPException(409, "لا يمكن إلغاء الموافقة على هذا الطلب")

    latest_request = db.query(AccountDeletionRequest).filter(
        AccountDeletionRequest.user_id == item.user_id
    ).order_by(AccountDeletionRequest.requested_at.desc()).with_for_update().first()

    if not latest_request or latest_request.id != item.id:
        raise HTTPException(409, "يوجد طلب أحدث؛ لا يمكن تعديل هذا الطلب القديم")

    user = db.query(User).filter(
        User.id == item.user_id
    ).with_for_update().first()

    if not user:
        raise HTTPException(404, "الحساب المرتبط بالطلب غير موجود")

    if user.role == UserRole.ADMIN:
        raise HTTPException(403, "لا يمكن إلغاء موافقة محو حساب الإدارة")

    now = datetime.datetime.now(timezone.utc)

    # الاحتفاظ ببيانات قرار الاعتماد الأصلي دون استبدالها
    item.status = "cancelled"
    item.cancelled_by = admin.id
    item.cancellation_note = note.strip()
    item.cancelled_at = now

    # reviewed_by و review_note و reviewed_at تبقى خاصة بقرار المراجعة الأصلي
    user.is_active = item.was_active

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذر إلغاء الموافقة")

    return {
        "message": "تم إلغاء الموافقة وإعادة حالة الحساب السابقة",
        "status": item.status,
        "account_reactivated": bool(user.is_active)
    }


@app.get("/admin/specialties")
def get_specialties(admin=Depends(require_admin), db=Depends(get_db)):
    return [{"id": s.id, "name": s.name} for s in db.query(Specialty).all()]

@app.post("/admin/specialties")
def add_specialty(data: dict, admin=Depends(require_admin), db=Depends(get_db)):
    name = data.get("name")
    if db.query(Specialty).filter(Specialty.name == name).first(): raise HTTPException(400, "التخصص موجود مسبقاً")
    s = Specialty(name=name); db.add(s); db.commit()
    return {"msg": "تم إضافة التخصص", "id": s.id}

@app.delete("/admin/specialties/{spec_id}")
def delete_specialty(spec_id: str, admin=Depends(require_admin), db=Depends(get_db)):
    s = db.query(Specialty).filter(Specialty.id == spec_id).first()
    if not s: raise HTTPException(404, "التخصص غير موجود")
    db.delete(s); db.commit()
    return {"msg": "تم حذف التخصص"}

@app.get("/admin/complaints")
def get_complaints(admin=Depends(require_admin), db=Depends(get_db)):
    return [{"id": c.id, "user_id": c.user_id, "subject": c.subject, "message": c.message, "status": c.status, "created_at": c.created_at} for c in db.query(Complaint).all()]

@app.put("/admin/complaints/{comp_id}")
def resolve_complaint(comp_id: str, status: ComplaintStatus, admin=Depends(require_admin), db=Depends(get_db)):
    c = db.query(Complaint).filter(Complaint.id == comp_id).first()
    if not c: raise HTTPException(404, "الشكوى غير موجودة")
    c.status = status; db.commit()
    return {"msg": f"تم تحديث الشكوى إلى {status}"}

@app.post("/admin/notifications")
def send_notification(data: dict, admin=Depends(require_admin), db=Depends(get_db)):
    n = Notification(title=data["title"], content=data["content"]); db.add(n); db.commit()
    return {"msg": "تم إرسال الإشعار", "id": n.id}

@app.get("/admin/notifications")
def get_notifications_admin(admin=Depends(require_admin), db=Depends(get_db)):
    return [{"id": n.id, "title": n.title, "content": n.content, "created_at": n.created_at} for n in db.query(Notification).order_by(Notification.created_at.desc()).all()]

@app.post("/admin/notifications/broadcast")
def broadcast_notification(data: dict, admin=Depends(require_admin), db=Depends(get_db)):
    title, content = data.get("title"), data.get("content")
    if not title or not content: raise HTTPException(400, "العنوان والمحتوى مطلوبان")
    n = Notification(title=title, content=content); db.add(n); db.commit()
    users = db.query(User).all()
    for user in users: send_notification_to_user(user.id, title, content, db)
    return {"msg": f"تم إرسال الإشعار لـ {len(users)} مستخدم"}

@app.get("/admin/activity-logs")
def get_activity_logs(admin=Depends(require_admin), db=Depends(get_db)):
    return [{"id": l.id, "user_id": l.user_id, "action": l.action, "details": l.details, "created_at": l.created_at} for l in db.query(ActivityLog).order_by(ActivityLog.created_at.desc()).limit(100).all()]

# ============================================================
# 17. التحليلات
# ============================================================
@app.get("/admin/analytics/consultations-per-month")
def consultations_per_month(admin=Depends(require_admin), db=Depends(get_db)):
    six_months_ago = datetime.datetime.now(timezone.utc) - timedelta(days=180)
    results = db.query(extract('month', Consultation.created_at).label('month'), func.count(Consultation.id).label('count')).filter(Consultation.created_at >= six_months_ago).group_by(extract('month', Consultation.created_at)).order_by(extract('month', Consultation.created_at)).all()
    month_names = {1:'يناير',2:'فبراير',3:'مارس',4:'أبريل',5:'مايو',6:'يونيو',7:'يوليو',8:'أغسطس',9:'سبتمبر',10:'أكتوبر',11:'نوفمبر',12:'ديسمبر'}
    return {"labels": [month_names.get(int(r[0]), str(r[0])) for r in results], "data": [int(r[1]) for r in results]}

@app.get("/admin/analytics/consultations-status")
def consultations_status(admin=Depends(require_admin), db=Depends(get_db)):
    results = db.query(Consultation.status, func.count(Consultation.id)).group_by(Consultation.status).all()
    status_map = {'pending':'معلقة','accepted':'مقبولة','rejected':'مرفوضة','completed':'مكتملة'}
    return {"labels": [status_map.get(str(r[0]), str(r[0])) for r in results], "data": [int(r[1]) for r in results], "colors": ['#ffa502','#2ed573','#ff4757','#3498db']}

@app.get("/admin/analytics/lawyers-performance")
def lawyers_performance(admin=Depends(require_admin), db=Depends(get_db)):
    results = db.query(User.full_name, func.count(Consultation.id).label('count')).join(Lawyer, Lawyer.user_id == User.id).join(Consultation, Consultation.lawyer_id == Lawyer.id).group_by(User.full_name).order_by(func.count(Consultation.id).desc()).limit(10).all()
    return {"labels": [r[0] for r in results], "data": [int(r[1]) for r in results]}

# ============================================================
# 18. نقاط عامة
# ============================================================
@app.get("/public/lawyers")
def get_public_lawyers(city: Optional[str]=None, db=Depends(get_db)):
    query = db.query(Lawyer).join(User).filter(User.is_active == 1)
    if city and city.strip(): query = query.filter(Lawyer.city.ilike(f"%{city.strip()}%"))
    return [{"id": l.id, "name": l.user.full_name, "city": l.city, "specialties": l.specialties} for l in query.all()]

# ============================================================
# 19. تشغيل الخادم
# ============================================================
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)

# ==================== نموذج الفواتير ====================
class Invoice(Base):
    __tablename__ = "invoices"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    lawyer_id = Column(String, ForeignKey("users.id"))
    amount = Column(Integer)  # المبلغ المستحق للمنصة (العمولة)
    description = Column(String)
    status = Column(String, default="unpaid")  # unpaid, paid
    due_date = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc) + timedelta(days=30))
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    paid_at = Column(DateTime, nullable=True)

Base.metadata.create_all(bind=engine)

# ==================== نقاط الفواتير ====================

@app.get("/lawyer/invoices")
def get_lawyer_invoices(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")
    invoices = db.query(Invoice).filter(Invoice.lawyer_id == current_user.id).order_by(Invoice.created_at.desc()).all()
    return [{
        "id": inv.id,
        "amount": inv.amount,
        "description": inv.description,
        "status": inv.status,
        "due_date": inv.due_date,
        "created_at": inv.created_at,
        "paid_at": inv.paid_at
    } for inv in invoices]

@app.post("/lawyer/invoices/{invoice_id}/pay")
def pay_invoice(
    invoice_id: str,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    if current_user.role != UserRole.LAWYER:
        raise HTTPException(403, "هذه الخدمة مخصصة للمحامين فقط")

    invoice = db.query(Invoice).filter(
        Invoice.id == invoice_id,
        Invoice.lawyer_id == current_user.id
    ).first()

    if not invoice:
        raise HTTPException(404, "الفاتورة غير موجودة")

    if invoice.status == "paid":
        raise HTTPException(400, "الفاتورة مدفوعة مسبقاً")

    # لا يُعتمد الدفع إلا بعد التحقق الفعلي من تحويل USDT على الشبكة.
    raise HTTPException(
        503,
        "الدفع الإلكتروني عبر USDT قيد التجهيز. لم يتم تسجيل أي دفعة."
    )


# ==================== نموذج إعدادات المنصة ====================
class PlatformSettings(Base):
    __tablename__ = "platform_settings"
    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    key = Column(String, unique=True)
    value = Column(String)
    updated_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc), onupdate=lambda: datetime.datetime.now(timezone.utc))


# ==================== البنية المالية لمنصة LegalNet ====================

class PaymentNetwork(Base):
    __tablename__ = "payment_networks"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    network_code = Column(String, unique=True, nullable=False)
    network_name = Column(String, nullable=False)
    network_type = Column(String, nullable=False)
    chain_id = Column(String, nullable=True)
    token_standard = Column(String, nullable=False)
    asset_identifier = Column(String, nullable=False)
    token_contract = Column(String, nullable=True)
    deposit_address = Column(String, nullable=True)
    confirmations_required = Column(Integer, nullable=False, default=1)
    enabled = Column(Integer, nullable=False, default=0)

    __table_args__ = (
        CheckConstraint("confirmations_required > 0"),
        CheckConstraint("enabled IN (0, 1)"),
    )



class NetworkMonitorConfig(Base):
    __tablename__ = "network_monitor_configs"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    network_code = Column(
        String,
        ForeignKey("payment_networks.network_code"),
        nullable=False
    )
    provider_name = Column(String, nullable=False)
    provider_type = Column(String, nullable=False)
    endpoint_env_key = Column(String, nullable=False)
    polling_interval_seconds = Column(Integer, nullable=False, default=15)
    cursor_value = Column(String, nullable=True)
    last_scan_at = Column(DateTime, nullable=True)
    status = Column(String, nullable=False, default="disabled")
    enabled = Column(Integer, nullable=False, default=0)
    created_at = Column(
        DateTime,
        default=lambda: datetime.datetime.now(timezone.utc)
    )

    __table_args__ = (
        UniqueConstraint(
            "network_code",
            "provider_name",
            name="uq_network_monitor_provider"
        ),
        CheckConstraint("polling_interval_seconds > 0"),
        CheckConstraint("enabled IN (0, 1)"),
        CheckConstraint(
            "status IN ('disabled', 'idle', 'running', 'error', 'paused')"
        ),
    )


class InvoiceDepositAddress(Base):
    __tablename__ = "invoice_deposit_addresses"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    invoice_id = Column(String, ForeignKey("invoices.id"), nullable=False)
    lawyer_id = Column(String, ForeignKey("users.id"), nullable=False)
    network_code = Column(String, ForeignKey("payment_networks.network_code"), nullable=False)
    deposit_address = Column(String, nullable=False)
    derivation_index = Column(Integer, nullable=False)
    status = Column(String, nullable=False, default="active")
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("invoice_id", "network_code", name="uq_invoice_network_address"),
        UniqueConstraint("network_code", "deposit_address", name="uq_network_deposit_address"),
        UniqueConstraint("network_code", "derivation_index", name="uq_network_derivation_index"),
        CheckConstraint("derivation_index >= 0"),
    )


class InvoicePayment(Base):
    __tablename__ = "invoice_payments"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    invoice_id = Column(String, ForeignKey("invoices.id"), nullable=False)
    lawyer_id = Column(String, ForeignKey("users.id"), nullable=False)
    network_code = Column(String, ForeignKey("payment_networks.network_code"), nullable=False)
    deposit_address = Column(String, nullable=False)
    expected_amount_minor = Column(Integer, nullable=False)
    received_amount_minor = Column(Integer, nullable=False, default=0)
    tx_hash = Column(String, nullable=True)
    block_number = Column(Integer, nullable=True)
    confirmations = Column(Integer, nullable=False, default=0)
    status = Column(String, nullable=False, default="pending")
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    confirmed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint("network_code", "tx_hash", name="uq_payment_network_tx"),
        CheckConstraint("expected_amount_minor > 0"),
        CheckConstraint("received_amount_minor >= 0"),
        CheckConstraint("confirmations >= 0"),
    )


class PlatformLedger(Base):
    __tablename__ = "platform_ledger"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    entry_type = Column(String, nullable=False)
    direction = Column(String, nullable=False)
    amount_minor = Column(Integer, nullable=False)
    currency_code = Column(String, nullable=False, default="USDT")
    source_type = Column(String, nullable=False)
    source_id = Column(String, nullable=False)
    network_code = Column(String, nullable=True)
    tx_hash = Column(String, nullable=True)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))

    __table_args__ = (
        UniqueConstraint("source_type", "source_id", name="uq_ledger_source"),
        CheckConstraint("direction IN ('credit', 'debit')"),
        CheckConstraint("amount_minor > 0"),
        CheckConstraint("currency_code = 'USDT'"),
    )


class PlatformWithdrawal(Base):
    __tablename__ = "platform_withdrawals"

    id = Column(String, primary_key=True, default=lambda: str(uuid.uuid4()))
    network_code = Column(String, ForeignKey("payment_networks.network_code"), nullable=False)
    destination_address = Column(String, nullable=False)
    amount_minor = Column(Integer, nullable=False)
    network_fee_minor = Column(Integer, nullable=False, default=0)
    tx_hash = Column(String, nullable=True)
    status = Column(String, nullable=False, default="requested")
    requested_by = Column(String, ForeignKey("users.id"), nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.datetime.now(timezone.utc))
    completed_at = Column(DateTime, nullable=True)

    __table_args__ = (
        UniqueConstraint("network_code", "tx_hash", name="uq_withdrawal_network_tx"),
        CheckConstraint("amount_minor > 0"),
        CheckConstraint("network_fee_minor >= 0"),
    )


Base.metadata.create_all(bind=engine)

# Release schema initialization lock after the final model registration.
_DATABASE_INIT_LOCK_CONNECTION.execute(
    text("SELECT pg_advisory_unlock(20261226, 1)")
)
_DATABASE_INIT_LOCK_CONNECTION.commit()
_DATABASE_INIT_LOCK_CONNECTION.close()


def get_platform_fee_percentage(db=None):
    if db is None:
        db = SessionLocal()
        close_db = True
    else:
        close_db = False
    setting = db.query(PlatformSettings).filter(PlatformSettings.key == "platform_fee_percentage").first()
    if not setting:
        # القيمة الافتراضية 10%
        setting = PlatformSettings(key="platform_fee_percentage", value="10")
        db.add(setting)
        db.commit()
        db.refresh(setting)
    if close_db:
        db.close()
    return float(setting.value)

# ==================== نقاط المشرف للدفع ====================

@app.get("/admin/invoices")
def admin_get_invoices(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    invoices = db.query(Invoice).order_by(Invoice.created_at.desc()).all()
    result = []
    for inv in invoices:
        lawyer = db.query(User).filter(User.id == inv.lawyer_id).first()
        result.append({
            "id": inv.id,
            "lawyer_name": lawyer.full_name if lawyer else "محذوف",
            "lawyer_email": lawyer.email if lawyer else "",
            "amount": inv.amount,
            "description": inv.description,
            "status": inv.status,
            "due_date": inv.due_date,
            "created_at": inv.created_at,
            "paid_at": inv.paid_at
        })
    return result

@app.put("/admin/invoices/{invoice_id}")
def admin_update_invoice(
    invoice_id: str,
    data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    invoice = db.query(Invoice).filter(Invoice.id == invoice_id).first()
    if not invoice:
        raise HTTPException(404, "الفاتورة غير موجودة")
    status = data.get("status")

    if status == "paid":
        raise HTTPException(
            403,
            "لا يمكن اعتماد الفاتورة كمدفوعة يدوياً. يجب التحقق من تحويل USDT أولاً."
        )

    if status == "unpaid":
        if invoice.status == "paid":
            raise HTTPException(
                400,
                "لا يمكن إلغاء حالة الدفع المعتمد من هذه الواجهة."
            )

        invoice.status = "unpaid"
        db.commit()
        return {"msg": "تم تحديث حالة الفاتورة إلى غير مدفوعة"}

    raise HTTPException(400, "الحالة غير صالحة")


def get_agreement_file_hash():
    agreement_path = os.path.join(
        os.path.dirname(os.path.abspath(__file__)),
        "static",
        "agreement.html"
    )
    try:
        with open(agreement_path, "rb") as agreement_file:
            return hashlib.sha256(agreement_file.read()).hexdigest()
    except OSError:
        raise HTTPException(503, "ملف اتفاقية المستخدم غير متاح")


@app.get("/api/public/agreement/current")
def public_current_agreement(db: Session = Depends(get_db)):
    agreement = db.query(AgreementVersion).filter(
        AgreementVersion.status == "approved"
    ).order_by(AgreementVersion.approved_at.desc()).first()

    if not agreement:
        raise HTTPException(503, "التسجيل غير متاح حالياً لعدم وجود اتفاقية معتمدة")

    current_hash = get_agreement_file_hash()
    if not agreement.content_sha256 or not hmac.compare_digest(
        agreement.content_sha256, current_hash
    ):
        raise HTTPException(
            503,
            "تم تحديث نص الاتفاقية. يلزم إصدار واعتماد نسخة جديدة قبل التسجيل"
        )

    return {
        "version": agreement.version,
        "content_sha256": agreement.content_sha256,
        "url": "/static/agreement.html"
    }


@app.get("/admin/agreements")
def admin_list_agreements(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    rows = db.query(AgreementVersion).order_by(
        AgreementVersion.created_at.desc()
    ).all()

    return {
        "agreements": [
            {
                "version": row.version,
                "status": row.status,
                "created_at": row.created_at.isoformat() if row.created_at else None,
                "created_by": row.created_by,
                "approved_at": row.approved_at.isoformat() if row.approved_at else None,
                "approved_by": row.approved_by,
                "disabled_at": row.disabled_at.isoformat() if row.disabled_at else None,
                "disabled_by": row.disabled_by,
                "content_sha256": row.content_sha256
            }
            for row in rows
        ]
    }


@app.post("/admin/agreements")
def admin_create_agreement(
    data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    version = str(data.get("version", "")).strip()

    if not re.fullmatch(r"[0-9]+\.[0-9]+(?:\.[0-9]+)?", version):
        raise HTTPException(400, "صيغة الإصدار غير صحيحة. مثال: 1.0 أو 1.1")

    existing = db.query(AgreementVersion).filter(
        AgreementVersion.version == version
    ).first()

    if existing:
        raise HTTPException(409, "هذا الإصدار مسجل مسبقاً")

    row = AgreementVersion(
        version=version,
        status="draft",
        created_by=admin.id
    )
    db.add(row)
    db.commit()

    return {"message": "تم إنشاء مسودة الإصدار", "version": version}


@app.post("/admin/agreements/{version}/approve")
def admin_approve_agreement(
    version: str,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    row = db.query(AgreementVersion).filter(
        AgreementVersion.version == version
    ).first()

    if not row:
        raise HTTPException(404, "الإصدار غير موجود")

    content_hash = get_agreement_file_hash()

    # لا نسمح بتغيير إصدار سبق اعتماده وإعادة استخدام رقمه
    if row.status == "approved" and row.content_sha256:
        if not hmac.compare_digest(row.content_sha256, content_hash):
            raise HTTPException(
                409,
                "محتوى الاتفاقية تغير. أنشئ إصداراً جديداً بدلاً من إعادة اعتماد هذا الإصدار"
            )

    now = datetime.datetime.now(timezone.utc)

    previous = db.query(AgreementVersion).filter(
        AgreementVersion.status == "approved",
        AgreementVersion.id != row.id
    ).all()

    for old in previous:
        old.status = "disabled"
        old.disabled_at = now
        old.disabled_by = admin.id

    row.status = "approved"
    row.content_sha256 = content_hash
    row.approved_by = admin.id
    row.approved_at = now
    row.disabled_by = None
    row.disabled_at = None

    db.commit()

    return {
        "message": "تم اعتماد الإصدار وتفعيل الاتفاقية",
        "version": row.version,
        "content_sha256": content_hash
    }


@app.post("/admin/agreements/{version}/disable")
def admin_disable_agreement(
    version: str,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    row = db.query(AgreementVersion).filter(
        AgreementVersion.version == version
    ).first()

    if not row:
        raise HTTPException(404, "الإصدار غير موجود")

    if row.status != "disabled":
        row.status = "disabled"
        row.disabled_at = datetime.datetime.now(timezone.utc)
        row.disabled_by = admin.id
        db.commit()

    return {"message": "تم تعطيل الإصدار", "version": version}


@app.get("/admin/platform-fee")
def admin_get_fee(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    fee = get_platform_fee_percentage(db)
    return {"platform_fee_percentage": fee}

@app.put("/admin/platform-fee")
def admin_set_fee(
    data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    percentage = data.get("percentage")
    if percentage is None or percentage < 0 or percentage > 100:
        raise HTTPException(400, "النسبة يجب أن تكون بين 0 و 100")
    setting = db.query(PlatformSettings).filter(PlatformSettings.key == "platform_fee_percentage").first()
    if not setting:
        setting = PlatformSettings(key="platform_fee_percentage", value=str(percentage))
        db.add(setting)
    else:
        setting.value = str(percentage)
    db.commit()
    return {"msg": "تم تحديث نسبة العمولة", "platform_fee_percentage": float(setting.value)}


import threading as _threading
import time as _time

_TLS_DIAGNOSTIC_LOCK = _threading.Lock()
_TLS_DIAGNOSTIC_STATE = {"last_run": 0.0}


@app.get("/admin/diagnostics/tls")
def admin_tls_diagnostics(
    admin: User = Depends(require_admin)
):
    if not _TLS_DIAGNOSTIC_LOCK.acquire(blocking=False):
        raise HTTPException(429, "اختبار TLS قيد التنفيذ حالياً.")

    try:
        now = _time.monotonic()
        if now - _TLS_DIAGNOSTIC_STATE["last_run"] < 60:
            raise HTTPException(429, "انتظر دقيقة قبل إعادة اختبار TLS.")

        _TLS_DIAGNOSTIC_STATE["last_run"] = now

        import ssl
        import sys
        import shutil
        import subprocess

        result = {
            "python_version": sys.version.split()[0],
            "openssl_version": ssl.OPENSSL_VERSION,
            "tls_1_3_available": bool(ssl.HAS_TLSv1_3),
            "openssl_binary_available": False,
            "google_default_test": None,
            "google_hybrid_test": None,
        }

        openssl = shutil.which("openssl")
        if not openssl:
            result["error"] = "OpenSSL command-line tool unavailable"
            return result

        result["openssl_binary_available"] = True

        tests = {
            "google_default_test": [],
            "google_hybrid_test": ["-groups", "X25519MLKEM768"],
        }

        for key, extra in tests.items():
            command = [
                openssl, "s_client",
                "-starttls", "smtp",
                "-connect", "smtp.gmail.com:587",
                "-servername", "smtp.gmail.com",
                "-tls1_3", "-brief",
                *extra,
            ]

            try:
                proc = subprocess.run(
                    command,
                    input="",
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                output = proc.stdout + "\n" + proc.stderr

                result[key] = {
                    "connected": "CONNECTION ESTABLISHED" in output,
                    "tls_1_3": "Protocol version: TLSv1.3" in output,
                    "certificate_verified": "Verification: OK" in output,
                    "negotiated_group": next(
                        (
                            line.split(":", 1)[1].strip()
                            for line in output.splitlines()
                            if "Negotiated TLS1.3 group:" in line
                        ),
                        None,
                    ),
                    "exit_code": proc.returncode,
                }
            except subprocess.TimeoutExpired:
                result[key] = {"error": "Connection timed out"}
            except Exception as exc:
                result[key] = {"error": type(exc).__name__}

        return result
    finally:
        _TLS_DIAGNOSTIC_LOCK.release()


@app.get("/admin/email-settings")
def admin_get_email_settings(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    keys = [
        "smtp_host",
        "smtp_port",
        "smtp_username",
        "smtp_password_encrypted",
        "smtp_sender",
        "smtp_use_tls",
    ]

    stored = {
        item.key: item.value
        for item in db.query(PlatformSettings).filter(
            PlatformSettings.key.in_(keys)
        ).all()
    }

    if stored:
        return {
            "host": stored.get("smtp_host", ""),
            "port": stored.get("smtp_port", "587"),
            "username": stored.get("smtp_username", ""),
            "sender": stored.get("smtp_sender", ""),
            "use_tls": stored.get("smtp_use_tls", "").strip().lower()
                in ("true", "1", "yes"),
            "password_configured": bool(
                stored.get("smtp_password_encrypted")
            ),
        }

    return {
        "host": os.getenv("SMTP_HOST", ""),
        "port": os.getenv("SMTP_PORT", "587"),
        "username": os.getenv("SMTP_USER", ""),
        "sender": os.getenv("SMTP_FROM", ""),
        "use_tls": os.getenv("SMTP_USE_TLS", "true").strip().lower()
            in ("true", "1", "yes"),
        "password_configured": bool(os.getenv("SMTP_PASSWORD")),
    }


@app.put("/admin/email-settings")
def admin_update_email_settings(
    data: dict,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    import re

    host = data.get("host")
    username = data.get("username")
    sender = data.get("sender")
    password = data.get("password", "")
    port = data.get("port")
    use_tls = data.get("use_tls")

    if not all(isinstance(value, str) for value in (
        host, username, sender, password
    )):
        raise HTTPException(400, "يرجى إدخال إعدادات البريد بصيغة صحيحة.")

    host = host.strip()
    username = username.strip()
    sender = sender.strip()

    if (
        not host
        or len(host) > 253
        or not re.fullmatch(r"[A-Za-z0-9.-]+", host)
        or ".." in host
    ):
        raise HTTPException(400, "عنوان SMTP غير صالح.")

    if not username or len(username) > 254:
        raise HTTPException(400, "اسم مستخدم SMTP غير صالح.")

    if (
        len(sender) > 254
        or not re.fullmatch(
            r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+",
            sender
        )
    ):
        raise HTTPException(400, "بريد المرسل غير صالح.")

    try:
        port = int(port)
    except (TypeError, ValueError):
        raise HTTPException(400, "منفذ SMTP غير صالح.")

    if not 1 <= port <= 65535:
        raise HTTPException(400, "منفذ SMTP خارج النطاق المسموح.")

    if use_tls is not True:
        raise HTTPException(400, "يجب تفعيل TLS.")

    if len(password) > 1024:
        raise HTTPException(400, "كلمة مرور SMTP طويلة جداً.")

    encrypted_setting = db.query(PlatformSettings).filter(
        PlatformSettings.key == "smtp_password_encrypted"
    ).first()

    if not password and not (
        encrypted_setting and encrypted_setting.value
    ):
        raise HTTPException(
            400,
            "كلمة مرور SMTP مطلوبة عند الإعداد لأول مرة."
        )

    values = {
        "smtp_host": host,
        "smtp_port": str(port),
        "smtp_username": username,
        "smtp_sender": sender,
        "smtp_use_tls": "true",
    }

    if password:
        try:
            values["smtp_password_encrypted"] = (
                get_smtp_encryption().encrypt(password.encode()).decode()
            )
        except Exception:
            raise HTTPException(
                503,
                "تعذر تشفير إعدادات البريد."
            )

    try:
        for key, value in values.items():
            setting = db.query(PlatformSettings).filter(
                PlatformSettings.key == key
            ).first()

            if setting:
                setting.value = value
            else:
                db.add(PlatformSettings(key=key, value=value))

        db.commit()

    except Exception:
        db.rollback()
        raise HTTPException(503, "تعذر حفظ إعدادات البريد.")

    return {
        "message": "تم حفظ إعدادات البريد بنجاح.",
        "password_configured": True,
    }


@app.post("/admin/email-settings/test")
def admin_test_email_settings(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    import ssl
    import logging

    logger = logging.getLogger("legalnet.smtp")

    if not admin.email:
        raise HTTPException(400, "لا يوجد بريد إلكتروني لحساب المدير.")

    try:
        settings = get_smtp_settings(db)

        message = EmailMessage()
        message["Subject"] = "اختبار إعدادات البريد - LegalNet"
        message["From"] = settings["sender"]
        message["To"] = admin.email
        message.set_content(
            "رسالة اختبار من منصة LegalNet."
        )

        with smtplib.SMTP(
            settings["host"],
            settings["port"],
            timeout=15
        ) as server:
            server.ehlo()
            server.starttls(context=ssl.create_default_context())
            server.ehlo()
            server.login(settings["username"], settings["password"])

            refused = server.send_message(message)

            if refused:
                codes = [result[0] for result in refused.values()]
                logger.error(
                    "SMTP recipient refusal. Refusal count=%d, codes=%s",
                    len(refused), codes
                )
                raise RuntimeError("SMTP recipient refusal")

        logger.info("SMTP test message accepted by SMTP server.")

        return {
            "message": "تم قبول الرسالة من خادم SMTP."
        }

    except HTTPException:
        raise
    except Exception as exc:
        logger.error(
            "SMTP test failed. Error type=%s",
            type(exc).__name__
        )
        raise HTTPException(
            503,
            "تعذر إرسال رسالة الاختبار. راجع سجل الخادم."
        )


@app.get("/admin/platform-wallet/summary")
def admin_platform_wallet_summary(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db)
):
    enabled_networks = db.query(PaymentNetwork).filter(
        PaymentNetwork.enabled == 1
    ).count()

    ledger_entries = db.query(PlatformLedger).count()
    withdrawal_records = db.query(PlatformWithdrawal).count()

    wallet_rows = db.query(UserWalletAddress).filter(
        UserWalletAddress.user_id == admin.id,
        UserWalletAddress.is_active == 1
    ).order_by(UserWalletAddress.created_at.desc()).all()

    wallet_addresses = [
        {
            "network_code": wallet.network_code,
            "chain_id": wallet.chain_id,
            "address": wallet.address,
            "verified": wallet.verified_at is not None,
            "verified_at": (
                wallet.verified_at.isoformat()
                if wallet.verified_at else None
            )
        }
        for wallet in wallet_rows
    ]

    ledger_rows = db.query(PlatformLedger).order_by(
        PlatformLedger.created_at.desc()
    ).limit(50).all()

    transactions = [
        {
            "id": entry.id,
            "entry_type": entry.entry_type,
            "direction": entry.direction,
            "amount_minor": entry.amount_minor,
            "currency_code": entry.currency_code,
            "source_type": entry.source_type,
            "source_id": entry.source_id,
            "network_code": entry.network_code,
            "tx_hash": entry.tx_hash,
            "created_at": (
                entry.created_at.isoformat()
                if entry.created_at else None
            )
        }
        for entry in ledger_rows
    ]

    verified_wallets = [
        wallet for wallet in wallet_addresses if wallet["verified"]
    ]

    return {
        "wallet_status": (
            "configured" if verified_wallets else "not_configured"
        ),
        "currency_code": "USDT",
        "wallet_addresses": verified_wallets,
        "confirmed_balance_minor": None,
        "collected_fees_minor": None,
        "pending_amount_minor": None,
        "withdrawn_amount_minor": None,
        "enabled_networks": enabled_networks,
        "ledger_entries_count": ledger_entries,
        "withdrawal_records_count": withdrawal_records,
        "transactions": transactions,
        "message": (
            "تم العثور على محفظة منصة موثّقة. "
            "الأرصدة الحقيقية تحتاج إلى قراءة الشبكة والتحقق منها."
            if verified_wallets else
            "لا يوجد عنوان محفظة موثّق مرتبط بحساب المدير حالياً."
        )
    }


# ==================== ADMIN PAYMENT NETWORK MANAGEMENT ====================

class PaymentNetworkCreate(BaseModel):
    network_code: str
    network_name: str
    network_type: str
    chain_id: str | None = None
    token_standard: str
    asset_identifier: str = "USDT"
    token_contract: str | None = None
    deposit_address: str | None = None
    confirmations_required: int = 1


class PaymentNetworkUpdate(BaseModel):
    network_name: str | None = None
    network_type: str | None = None
    chain_id: str | None = None
    token_standard: str | None = None
    asset_identifier: str | None = None
    token_contract: str | None = None
    deposit_address: str | None = None
    confirmations_required: int | None = None
    enabled: int | None = None


def serialize_payment_network(network):
    return {
        "id": network.id,
        "network_code": network.network_code,
        "network_name": network.network_name,
        "network_type": network.network_type,
        "chain_id": network.chain_id,
        "token_standard": network.token_standard,
        "asset_identifier": network.asset_identifier,
        "token_contract": network.token_contract,
        "deposit_address": network.deposit_address,
        "confirmations_required": network.confirmations_required,
        "enabled": network.enabled,
    }


@app.get("/admin/payment-networks")
def admin_list_payment_networks(
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    networks = (
        db.query(PaymentNetwork)
        .order_by(PaymentNetwork.network_name.asc())
        .all()
    )
    return {
        "networks": [serialize_payment_network(n) for n in networks],
        "total": len(networks),
    }


@app.post("/admin/payment-networks")
def admin_create_payment_network(
    payload: PaymentNetworkCreate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from sqlalchemy.exc import IntegrityError

    code = payload.network_code.strip().lower()

    if not re.fullmatch(r"[a-z0-9_-]{2,50}", code):
        raise HTTPException(400, "رمز الشبكة غير صالح.")

    required = {
        "network_name": payload.network_name,
        "network_type": payload.network_type,
        "token_standard": payload.token_standard,
    }
    for field, value in required.items():
        if not value or not value.strip():
            raise HTTPException(400, f"الحقل {field} مطلوب.")

    if payload.asset_identifier.strip().upper() != "USDT":
        raise HTTPException(400, "المنصة تدعم USDT فقط.")

    if payload.confirmations_required < 1:
        raise HTTPException(400, "عدد التأكيدات يجب أن يكون واحداً على الأقل.")

    if db.query(PaymentNetwork).filter(
        PaymentNetwork.network_code == code
    ).first():
        raise HTTPException(409, "رمز الشبكة موجود مسبقاً.")

    network = PaymentNetwork(
        network_code=code,
        network_name=payload.network_name.strip(),
        network_type=payload.network_type.strip(),
        chain_id=payload.chain_id.strip() if payload.chain_id else None,
        token_standard=payload.token_standard.strip(),
        asset_identifier="USDT",
        token_contract=payload.token_contract.strip() if payload.token_contract else None,
        deposit_address=payload.deposit_address.strip() if payload.deposit_address else None,
        confirmations_required=payload.confirmations_required,
        enabled=0,
    )

    try:
        db.add(network)
        db.commit()
        db.refresh(network)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "تعذر إضافة الشبكة بسبب تعارض في البيانات.")

    return {
        "message": "تمت إضافة الشبكة، وهي معطّلة افتراضياً.",
        "network": serialize_payment_network(network),
    }


@app.put("/admin/payment-networks/{network_code}")
def admin_update_payment_network(
    network_code: str,
    payload: PaymentNetworkUpdate,
    admin: User = Depends(require_admin),
    db: Session = Depends(get_db),
):
    from sqlalchemy.exc import IntegrityError

    network = db.query(PaymentNetwork).filter(
        PaymentNetwork.network_code == network_code.lower()
    ).first()

    if not network:
        raise HTTPException(404, "الشبكة غير موجودة.")

    changes = payload.model_dump(exclude_unset=True)

    if not changes:
        raise HTTPException(400, "لم يتم إرسال أي تعديلات.")

    if "asset_identifier" in changes:
        value = changes["asset_identifier"]
        if value is None or value.strip().upper() != "USDT":
            raise HTTPException(400, "المنصة تدعم USDT فقط.")
        changes["asset_identifier"] = "USDT"

    if "confirmations_required" in changes:
        value = changes["confirmations_required"]
        if value is None or value < 1:
            raise HTTPException(400, "عدد التأكيدات يجب أن يكون واحداً على الأقل.")

    if "enabled" in changes:
        if changes["enabled"] not in (0, 1):
            raise HTTPException(400, "قيمة التفعيل يجب أن تكون 0 أو 1.")

    for field in (
        "network_name",
        "network_type",
        "token_standard",
    ):
        if field in changes:
            value = changes[field]
            if value is None or not value.strip():
                raise HTTPException(400, f"الحقل {field} لا يمكن أن يكون فارغاً.")
            changes[field] = value.strip()

    for field in ("chain_id", "token_contract", "deposit_address"):
        if field in changes and changes[field] is not None:
            changes[field] = changes[field].strip() or None

    for field, value in changes.items():
        setattr(network, field, value)

    try:
        db.commit()
        db.refresh(network)
    except IntegrityError:
        db.rollback()
        raise HTTPException(409, "تعذر حفظ التعديلات بسبب تعارض في البيانات.")

    return {
        "message": "تم تحديث بيانات الشبكة.",
        "network": serialize_payment_network(network),
    }


# PROFILE CHANGE REQUEST API

# PROFILE CHANGE REQUEST API

PROFILE_FIELDS = {
    "client": {
        "full_name": ("user", "full_name"),
        "phone": ("profile", "phone"),
        "city": ("profile", "city"),
        "country": ("profile", "country"),
    },
    "lawyer": {
        "full_name": ("user", "full_name"),
        "phone": ("profile", "phone"),
        "city": ("profile", "city"),
        "country": ("profile", "country"),
    },
    "trainee": {
        "full_name": ("user", "full_name"),
        "phone": ("profile", "phone"),
        "city": ("profile", "city"),
        "country": ("profile", "country"),
        "university": ("profile", "university"),
        "study_specialty": ("profile", "study_specialty"),
        "education_status": ("profile", "education_status"),
    },
}

def profile_change_role_name(role):
    return role.value if hasattr(role, "value") else str(role)

def get_profile_change_profile(db, user):
    role = profile_change_role_name(user.role)
    models = {
        "client": Client,
        "lawyer": Lawyer,
        "trainee": Trainee,
    }
    model = models.get(role)
    if model is None:
        raise HTTPException(403, "هذا الحساب لا يملك ملفاً شخصياً قابلاً للتعديل")
    profile = db.query(model).filter(model.user_id == user.id).first()
    if not profile:
        raise HTTPException(404, "الملف الشخصي غير موجود")
    return profile

@app.post("/users/me/profile-change-requests")
def create_profile_change_request(
    data: dict,
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    role = profile_change_role_name(current_user.role)
    allowed = PROFILE_FIELDS.get(role)
    if not allowed:
        raise HTTPException(403, "غير مسموح لهذا الحساب")

    changes = data.get("changes")
    reason = str(data.get("reason") or "").strip()

    if not isinstance(changes, dict) or not changes:
        raise HTTPException(400, "يجب تحديد البيانات المطلوب تعديلها")
    if len(changes) > len(allowed):
        raise HTTPException(400, "عدد الحقول غير صالح")
    if not reason or len(reason) > 2000:
        raise HTTPException(400, "سبب التعديل مطلوب وبحد أقصى 2000 حرف")

    profile = get_profile_change_profile(db, current_user)
    clean = {}

    for field, value in changes.items():
        if field not in allowed:
            raise HTTPException(400, f"الحقل غير مسموح: {field}")
        if not isinstance(value, str):
            raise HTTPException(400, "يجب إرسال قيم نصية")
        value = value.strip()
        if not value or len(value) > 500:
            raise HTTPException(400, "قيمة الحقل فارغة أو طويلة جداً")
        if field == "education_status" and value not in ("طالب جامعي", "خريج"):
            raise HTTPException(400, "الحالة التعليمية غير صالحة")

        target, attr = allowed[field]
        current = getattr(current_user if target == "user" else profile, attr, None)
        clean[field] = {"old": current or "", "new": value}

    pending = db.query(ProfileChangeRequest).filter(
        ProfileChangeRequest.user_id == current_user.id,
        ProfileChangeRequest.status == "pending"
    ).first()
    if pending:
        raise HTTPException(409, "لديك طلب تعديل قيد المراجعة")

    request = ProfileChangeRequest(
        user_id=current_user.id,
        changes=json.dumps(clean, ensure_ascii=False),
        reason=reason
    )
    db.add(request)
    db.commit()
    db.refresh(request)

    return {"msg": "تم إرسال طلب التعديل إلى الإدارة", "request_id": request.id}

@app.get("/users/me/profile-change-requests")
def get_my_profile_change_requests(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    rows = db.query(ProfileChangeRequest).filter(
        ProfileChangeRequest.user_id == current_user.id
    ).order_by(ProfileChangeRequest.created_at.desc()).limit(50).all()

    return [{
        "id": row.id,
        "changes": json.loads(row.changes),
        "reason": row.reason,
        "status": row.status,
        "review_note": row.review_note,
        "created_at": row.created_at.isoformat() if row.created_at else None,
        "reviewed_at": row.reviewed_at.isoformat() if row.reviewed_at else None,
    } for row in rows]

@app.get("/admin/profile-change-requests")
def admin_profile_change_requests(
    status: str = "pending",
    current_user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    if status not in ("pending", "approved", "rejected", "all"):
        raise HTTPException(400, "حالة الطلب غير صالحة")

    query = db.query(ProfileChangeRequest)
    if status != "all":
        query = query.filter(ProfileChangeRequest.status == status)

    rows = query.order_by(ProfileChangeRequest.created_at.desc()).limit(200).all()
    result = []

    for row in rows:
        user = db.query(User).filter(User.id == row.user_id).first()
        result.append({
            "id": row.id,
            "user_id": row.user_id,
            "name": user.full_name if user else "حساب غير موجود",
            "email": user.email if user else "",
            "role": profile_change_role_name(user.role) if user else "",
            "changes": json.loads(row.changes),
            "reason": row.reason,
            "status": row.status,
            "review_note": row.review_note,
            "created_at": row.created_at.isoformat() if row.created_at else None,
        })

    return result

@app.post("/admin/profile-change-requests/{request_id}/review")
def review_profile_change_request(
    request_id: str,
    data: dict,
    current_user=Depends(require_admin),
    db: Session = Depends(get_db)
):
    request = db.query(ProfileChangeRequest).filter(
        ProfileChangeRequest.id == request_id
    ).with_for_update().first()

    if not request:
        raise HTTPException(404, "طلب التعديل غير موجود")
    if request.status != "pending":
        raise HTTPException(409, "تمت مراجعة هذا الطلب سابقاً")

    decision = data.get("decision")
    note = str(data.get("note") or "").strip()

    if decision not in ("approved", "rejected"):
        raise HTTPException(400, "قرار المراجعة غير صالح")
    if decision == "rejected" and not note:
        raise HTTPException(400, "سبب الرفض مطلوب")

    user = db.query(User).filter(User.id == request.user_id).with_for_update().first()
    if not user:
        raise HTTPException(404, "المستخدم غير موجود")

    if decision == "approved":
        role = profile_change_role_name(user.role)
        allowed = PROFILE_FIELDS.get(role)
        if not allowed:
            raise HTTPException(409, "نوع الحساب لم يعد صالحاً لهذا الطلب")

        profile = get_profile_change_profile(db, user)
        changes = json.loads(request.changes)

        for field, item in changes.items():
            if field not in allowed or not isinstance(item, dict) or "new" not in item:
                raise HTTPException(409, "بيانات الطلب غير صالحة")

            target, attr = allowed[field]
            obj = user if target == "user" else profile

            # لا نطبق الطلب إذا تغيرت القيمة الأصلية بعد إرساله
            if str(getattr(obj, attr, None) or "") != str(item.get("old") or ""):
                raise HTTPException(409, "تغيرت البيانات الأصلية؛ يلزم إرسال طلب جديد")

            setattr(obj, attr, item["new"])

    request.status = decision
    request.review_note = note or None
    request.reviewed_by = current_user.id
    request.reviewed_at = datetime.datetime.now(timezone.utc)

    try:
        db.commit()
    except Exception:
        db.rollback()
        raise HTTPException(500, "تعذرت معالجة طلب التعديل")

    return {"msg": "تمت مراجعة طلب التعديل بنجاح", "status": decision}



def _current_personal_image_profile(db, user):
    role = profile_change_role_name(user.role)
    if role not in ("client", "trainee"):
        raise HTTPException(403, "هذه الخدمة مخصصة للموكلين والمتدربين")

    return get_profile_change_profile(db, user)


@app.get("/users/me/profile/image")
def get_my_personal_profile_image(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    profile = _current_personal_image_profile(db, current_user)

    if not profile.profile_image:
        raise HTTPException(404, "الصورة الشخصية غير موجودة")

    uploads_root = os.path.realpath("uploads")
    file_path = os.path.realpath(profile.profile_image)

    if os.path.commonpath([uploads_root, file_path]) != uploads_root:
        raise HTTPException(403, "مسار الملف غير مسموح")

    if not os.path.isfile(file_path):
        raise HTTPException(404, "ملف الصورة غير موجود")

    return FileResponse(file_path)


@app.post("/users/me/profile/image")
async def upload_my_personal_profile_image(
    file: UploadFile = File(...),
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    profile = _current_personal_image_profile(db, current_user)

    max_size = 5 * 1024 * 1024
    content = await file.read(max_size + 1)

    if not content:
        raise HTTPException(400, "الملف فارغ")

    if len(content) > max_size:
        raise HTTPException(413, "حجم الصورة يتجاوز 5 ميغابايت")

    formats = {
        "JPEG": ("jpg", "JPEG"),
        "PNG": ("png", "PNG"),
        "WEBP": ("webp", "WEBP")
    }

    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", Image.DecompressionBombWarning)

            with Image.open(BytesIO(content)) as img:
                detected_format = img.format

                if detected_format not in formats:
                    raise HTTPException(400, "صيغة الصورة غير مدعومة")

                if img.width * img.height > 20_000_000:
                    raise HTTPException(400, "أبعاد الصورة كبيرة جداً")

                img.verify()

            with Image.open(BytesIO(content)) as img:
                img.load()
                img = ImageOps.exif_transpose(img)

                if detected_format == "JPEG":
                    img = img.convert("RGB")

                output = BytesIO()

                if detected_format == "JPEG":
                    img.save(output, format="JPEG", quality=90, optimize=True)
                elif detected_format == "PNG":
                    img.save(output, format="PNG", optimize=True)
                else:
                    img.save(output, format="WEBP", quality=90)

                safe_content = output.getvalue()

    except HTTPException:
        raise
    except Exception:
        raise HTTPException(400, "ملف الصورة تالف أو غير صالح")

    ext, _ = formats[detected_format]
    os.makedirs("uploads", exist_ok=True)

    filename = f"profile_{uuid.uuid4().hex}.{ext}"
    file_path = os.path.join("uploads", filename)

    old_path = profile.profile_image

    try:
        with open(file_path, "xb") as f:
            f.write(safe_content)

        profile.profile_image = file_path
        db.commit()

    except Exception:
        db.rollback()
        if os.path.exists(file_path):
            os.remove(file_path)
        raise HTTPException(500, "تعذر حفظ الصورة")

    # حذف الصورة القديمة بعد نجاح حفظ الصورة الجديدة، إذا كانت داخل uploads.
    if old_path:
        try:
            uploads_root = os.path.realpath("uploads")
            previous = os.path.realpath(old_path)
            if (
                os.path.commonpath([uploads_root, previous]) == uploads_root
                and os.path.isfile(previous)
                and previous != os.path.realpath(file_path)
            ):
                os.remove(previous)
        except (OSError, ValueError):
            pass

    return {"msg": "تم رفع الصورة الشخصية بنجاح"}


@app.get("/users/me/profile-settings")
def get_my_profile_settings(
    current_user=Depends(get_current_user),
    db: Session = Depends(get_db)
):
    role = profile_change_role_name(current_user.role)
    if role not in PROFILE_FIELDS:
        raise HTTPException(403, "هذا الحساب لا يملك إعدادات ملف شخصي")

    profile = get_profile_change_profile(db, current_user)

    result = {
        "role": role,
        "full_name": current_user.full_name or "",
        "email": current_user.email or "",
        "phone": getattr(profile, "phone", None) or "",
        "city": getattr(profile, "city", None) or "",
        "country": getattr(profile, "country", None) or "",
        "has_profile_image": bool(
            getattr(profile, "profile_image", None)
        ),
    }

    if role == "trainee":
        result.update({
            "university": profile.university or "",
            "study_specialty": profile.study_specialty or "",
            "education_status": profile.education_status or "",
        })

    elif role == "lawyer":
        result.update({
            "bio": profile.bio or "",
            "years_experience": profile.years_experience or 0,
            "specialties": profile.specialties or "",
            "working_hours": profile.working_hours or "",
        })

    return result
