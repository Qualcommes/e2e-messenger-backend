from datetime import datetime, timezone
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field

app = FastAPI(
    title="E2E Messenger Backend",
    description="Relay server for public keys and end-to-end encrypted message envelopes.",
    version="0.1.0",
)


class RegisterRequest(BaseModel):
    username: str = Field(..., min_length=2, max_length=32)
    public_key: str = Field(..., min_length=10)


class RegisterResponse(BaseModel):
    user_id: int
    username: str


class UserPublicKeyResponse(BaseModel):
    user_id: int
    username: str
    public_key: str


class SendMessageRequest(BaseModel):
    sender_id: int
    recipient_id: int
    encrypted_aes_key: str = Field(..., min_length=1)
    nonce: str = Field(..., min_length=1)
    ciphertext: str = Field(..., min_length=1)


class MessageItem(BaseModel):
    id: int
    sender_id: int
    recipient_id: int
    encrypted_aes_key: str
    nonce: str
    ciphertext: str
    created_at: str


class SendMessageResponse(BaseModel):
    message_id: int
    created_at: str


# Временное хранилище в памяти на время работы контейнера (MVP)
_users_by_id: dict[int, dict] = {}
_username_to_id: dict[str, int] = {}
_messages: list[dict] = []
_next_user_id: int = 1
_next_message_id: int = 1


@app.get("/health")
def health_check() -> dict:
    return {
        "status": "ok",
        "users_count": len(_users_by_id),
        "messages_count": len(_messages),
    }


@app.post("/register", response_model=RegisterResponse)
def register_user(payload: RegisterRequest) -> RegisterResponse:
    global _next_user_id
    normalized_name = payload.username.strip()
    if not normalized_name:
        raise HTTPException(status_code=400, detail="Username cannot be empty")

    if normalized_name in _username_to_id:
        user_id = _username_to_id[normalized_name]
        _users_by_id[user_id]["public_key"] = payload.public_key
        return RegisterResponse(user_id=user_id, username=normalized_name)

    user_id = _next_user_id
    _next_user_id += 1

    _users_by_id[user_id] = {
        "user_id": user_id,
        "username": normalized_name,
        "public_key": payload.public_key,
    }
    _username_to_id[normalized_name] = user_id

    return RegisterResponse(user_id=user_id, username=normalized_name)


@app.get("/users/{username}", response_model=UserPublicKeyResponse)
def get_user_by_username(username: str) -> UserPublicKeyResponse:
    normalized_name = username.strip()
    user_id = _username_to_id.get(normalized_name)
    if user_id is None:
        raise HTTPException(status_code=404, detail="User not found")

    user = _users_by_id[user_id]
    return UserPublicKeyResponse(
        user_id=user["user_id"],
        username=user["username"],
        public_key=user["public_key"],
    )


@app.post("/messages", response_model=SendMessageResponse)
def send_message(payload: SendMessageRequest) -> SendMessageResponse:
    global _next_message_id

    if payload.sender_id not in _users_by_id:
        raise HTTPException(status_code=404, detail="Sender not found")
    if payload.recipient_id not in _users_by_id:
        raise HTTPException(status_code=404, detail="Recipient not found")

    created_at = datetime.now(timezone.utc).isoformat()
    msg_id = _next_message_id
    _next_message_id += 1

    record = {
        "id": msg_id,
        "sender_id": payload.sender_id,
        "recipient_id": payload.recipient_id,
        "encrypted_aes_key": payload.encrypted_aes_key,
        "nonce": payload.nonce,
        "ciphertext": payload.ciphertext,
        "created_at": created_at,
    }
    _messages.append(record)

    return SendMessageResponse(message_id=msg_id, created_at=created_at)


@app.get("/messages", response_model=list[MessageItem])
def get_messages(
    user_id: int = Query(..., description="ID текущего пользователя"),
    peer_id: int = Query(..., description="ID собеседника"),
    since_id: int = Query(0, ge=0, description="Вернуть сообщения с id > since_id"),
) -> list[MessageItem]:
    if user_id not in _users_by_id or peer_id not in _users_by_id:
        raise HTTPException(status_code=404, detail="User or peer not found")

    # Возвращаем сообщения между user_id и peer_id с id > since_id
    result = [
        MessageItem(**m)
        for m in _messages
        if m["id"] > since_id
        and (
            (m["sender_id"] == user_id and m["recipient_id"] == peer_id)
            or (m["sender_id"] == peer_id and m["recipient_id"] == user_id)
        )
    ]
    return result
