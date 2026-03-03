from sqlmodel import SQLModel, Session, create_engine
from app.core.config import settings

engine = create_engine(settings.DATABASE_URL, echo=settings.DEBUG)


def get_session():
    """FastAPI dependency that yields a database session."""
    with Session(engine) as session:
        yield session
