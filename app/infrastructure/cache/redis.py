"""
Adaptador de Redis para Caché, Revocación de Tokens y Event Streams.
"""

import logging
import asyncio
import secrets
from contextlib import asynccontextmanager
from typing import AsyncGenerator, AsyncIterator, Optional
import redis.asyncio as redis
from redis.exceptions import RedisError
from app.core.config import settings

logger = logging.getLogger(__name__)

DEVICE_OPERATION_LOCK_TTL_SECONDS = 300
_RELEASE_DEVICE_LOCK_SCRIPT = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("del", KEYS[1])
end
return 0
"""
_RENEW_DEVICE_LOCK_SCRIPT = """
if redis.call("get", KEYS[1]) == ARGV[1] then
    return redis.call("expire", KEYS[1], ARGV[2])
end
return 0
"""


class DeviceOperationLockedError(Exception):
    """Raised when another operation already owns a device lock."""

    def __init__(self, device_id: str, active_operation: Optional[str] = None):
        self.device_id = device_id
        self.active_operation = active_operation
        super().__init__(f"An operation is already running for device {device_id}.")


async def get_device_operation_status(
    redis_client: Optional[redis.Redis], device_id: object
) -> Optional[str]:
    """Returns the operation name encoded in a currently held device lock."""
    if redis_client is None:
        return None
    lock_value = await redis_client.get(f"lock:device:operation:{device_id}")
    if not lock_value:
        return None
    operation, separator, _ = lock_value.partition(":")
    return operation if separator else "operation"


async def get_device_operation_statuses(
    redis_client: Optional[redis.Redis], device_ids: list[object]
) -> dict[str, Optional[str]]:
    """Fetches the active operation for several devices in one Redis round trip."""
    ids = [str(device_id) for device_id in device_ids]
    if redis_client is None or not ids:
        return {device_id: None for device_id in ids}
    lock_values = await redis_client.mget(
        [f"lock:device:operation:{device_id}" for device_id in ids]
    )
    statuses: dict[str, Optional[str]] = {}
    for device_id, lock_value in zip(ids, lock_values):
        if not lock_value:
            statuses[device_id] = None
            continue
        operation, separator, _ = lock_value.partition(":")
        statuses[device_id] = operation if separator else "operation"
    return statuses


async def _renew_device_lock(
    redis_client: redis.Redis,
    lock_key: str,
    owner: str,
    ttl_seconds: int,
    owner_task: asyncio.Task,
) -> None:
    while True:
        await asyncio.sleep(ttl_seconds / 3)
        try:
            renewed = await redis_client.eval(
                _RENEW_DEVICE_LOCK_SCRIPT, 1, lock_key, owner, ttl_seconds
            )
        except RedisError:
            logger.exception("Could not renew device operation lock %s", lock_key)
            owner_task.cancel()
            return
        if not renewed:
            logger.error("Device operation lock ownership lost for %s", lock_key)
            owner_task.cancel()
            return


@asynccontextmanager
async def device_operation_lock(
    redis_client: Optional[redis.Redis],
    device_id: object,
    operation: str,
    *,
    ttl_seconds: int = DEVICE_OPERATION_LOCK_TTL_SECONDS,
) -> AsyncIterator[None]:
    """Acquire a renewable per-device Redis lease and release it only if still owned."""
    if redis_client is None:
        yield
        return

    device_id_text = str(device_id)
    lock_key = f"lock:device:operation:{device_id_text}"
    owner = f"{operation}:{secrets.token_urlsafe(24)}"
    acquired = await redis_client.set(lock_key, owner, nx=True, ex=ttl_seconds)
    if not acquired:
        active_operation = await get_device_operation_status(redis_client, device_id_text)
        raise DeviceOperationLockedError(device_id_text, active_operation)

    owner_task = asyncio.current_task()
    if owner_task is None:
        raise RuntimeError("Device locks must be acquired from an active asyncio task.")
    renewal_task = asyncio.create_task(
        _renew_device_lock(redis_client, lock_key, owner, ttl_seconds, owner_task)
    )
    try:
        yield
    finally:
        renewal_task.cancel()
        try:
            await renewal_task
        except asyncio.CancelledError:
            pass
        await redis_client.eval(_RELEASE_DEVICE_LOCK_SCRIPT, 1, lock_key, owner)


# Pool global de conexiones resiliente
redis_pool = redis.ConnectionPool.from_url(
    settings.REDIS_URL,
    decode_responses=True,
    max_connections=settings.REDIS_POOL_SIZE,
    socket_timeout=5.0,
    socket_connect_timeout=5.0,
    retry_on_timeout=True,
)


def get_redis_client() -> redis.Redis:
    """Retorna una instancia de cliente de Redis conectada al pool global."""
    return redis.Redis(connection_pool=redis_pool)


async def get_redis() -> AsyncGenerator[redis.Redis, None]:
    """Inyector de dependencia para FastApi (rutas HTTP)."""
    client = get_redis_client()
    try:
        yield client
    finally:
        await client.close()


async def close_redis_pool() -> None:
    """Cierra las conexiones del pool global durante el shutdown de la aplicación."""
    logger.info("Cerrando pool de conexiones Redis...")
    await redis_pool.disconnect()