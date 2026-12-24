"""Isolated local development storage layer.

This module abstracts user and blood request persistence behind simple
repository interfaces so they can be swapped for Amazon DynamoDB in later
tasks without changing Flask route logic.
"""

from datetime import datetime, timezone
from threading import Lock
import uuid


class LocalUserStore:
    """Thread-safe in-memory user store for initial local development."""

    def __init__(self):
        self._users_by_email = {}
        self._lock = Lock()

    def get_by_email(self, email):
        """Return a copy of the user record for a normalized email, or None."""
        normalized = email.strip().lower()
        with self._lock:
            user = self._users_by_email.get(normalized)
            return dict(user) if user else None

    def create_user(self, *, name, email, phone, password_hash, role, blood_group="", city=""):
        """Store a new user record if the email is not already registered.

        Raises:
            ValueError: If a user with the normalized email already exists.
        """
        normalized = email.strip().lower()
        with self._lock:
            if normalized in self._users_by_email:
                raise ValueError("Email already registered.")

            record = {
                "user_id": str(uuid.uuid4()),
                "name": name,
                "email": normalized,
                "phone": phone,
                "password_hash": password_hash,
                "role": role,
                "blood_group": blood_group,
                "city": city,
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._users_by_email[normalized] = record
            return dict(record)

    def clear(self):
        """Remove all stored users (intended for automated testing)."""
        with self._lock:
            self._users_by_email.clear()


class LocalBloodRequestStore:
    """Thread-safe in-memory blood request store for initial local development."""

    def __init__(self):
        self._requests = []
        self._lock = Lock()

    def create_request(
        self,
        *,
        recipient_id,
        recipient_name,
        patient_name,
        blood_group,
        units,
        hospital_name,
        location,
        contact_number,
        urgency,
        description="",
    ):
        """Create and store a new blood request with initial status 'Pending'."""
        with self._lock:
            record = {
                "request_id": f"REQ-{uuid.uuid4().hex[:8].upper()}",
                "recipient_id": recipient_id,
                "recipient_name": recipient_name,
                "patient_name": patient_name,
                "blood_group": blood_group,
                "units": units,
                "hospital_name": hospital_name,
                "location": location,
                "contact_number": contact_number,
                "urgency": urgency,
                "description": description,
                "status": "Pending",
                "created_at": datetime.now(timezone.utc).isoformat(),
            }
            self._requests.insert(0, record)
            return dict(record)

    def get_by_recipient(self, recipient_id):
        """Return copies of all requests submitted by the given recipient."""
        with self._lock:
            return [dict(r) for r in self._requests if r["recipient_id"] == recipient_id]

    def get_all(self):
        """Return copies of all submitted blood requests."""
        with self._lock:
            return [dict(r) for r in self._requests]

    def clear(self):
        """Remove all stored blood requests (intended for automated testing)."""
        with self._lock:
            self._requests.clear()


user_store = LocalUserStore()
request_store = LocalBloodRequestStore()
