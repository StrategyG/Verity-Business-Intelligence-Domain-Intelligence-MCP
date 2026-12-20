from contextlib import asynccontextmanager


def build_async_session_factory(database_url: str):
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    engine = create_async_engine(database_url, pool_pre_ping=True)
    return async_sessionmaker(engine, expire_on_commit=False)


@asynccontextmanager
async def tenant_context(session, tenant_id: str):
    from sqlalchemy import text

    async with session.begin():
        await session.execute(text("SET LOCAL app.current_tenant_id = :tid"), {"tid": tenant_id})
        yield session
