from fastapi import FastAPI, Depends, HTTPException
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy.orm import Session
from app import models, schemas, crud, auth, database

models.Base.metadata.create_all(bind=database.engine)

app = FastAPI(title="User Service")

@app.post("/register", response_model=schemas.UserOut)
def register(user: schemas.UserCreate, db: Session = Depends(auth.get_db)):
    db_user = db.query(models.User).filter((models.User.username == user.username) | (models.User.email == user.email)).first()
    if db_user:
        raise HTTPException(status_code=400, detail="Username or email already registered")
    return crud.create_user(db, user)

@app.post("/login", response_model=schemas.Token)
def login(form_data: OAuth2PasswordRequestForm = Depends(), db: Session = Depends(auth.get_db)):
    user = crud.authenticate_user(db, form_data.username, form_data.password)
    if not user:
        raise HTTPException(status_code=400, detail="Incorrect username or password")
    access_token = auth.create_access_token(data={"sub": user.username})
    return {"access_token": access_token, "token_type": "bearer"}

@app.get("/profile", response_model=schemas.UserOut)
def profile(current_user: models.User = Depends(auth.get_current_user)):
    return current_user

@app.put("/profile", response_model=schemas.UserOut)
def update_profile(updated_user: schemas.UserCreate, db: Session = Depends(auth.get_db), current_user: models.User = Depends(auth.get_current_user)):
    if updated_user.username != current_user.username:
        db_user = db.query(models.User).filter(models.User.username == updated_user.username).first()
        if db_user:
            raise HTTPException(status_code=400, detail="Username already taken")
    if updated_user.email != current_user.email:
        db_user = db.query(models.User).filter(models.User.email == updated_user.email).first()
        if db_user:
            raise HTTPException(status_code=400, detail="Email already registered")
    
    current_user.username = updated_user.username
    current_user.email = updated_user.email
    if updated_user.password:
        current_user.hashed_password = auth.hash_password(updated_user.password)
    
    db.commit()
    db.refresh(current_user)
    return current_user


@app.get("/users/{user_id}", response_model=schemas.UserOut)
def get_user(user_id: int, db: Session = Depends(auth.get_db)):
    user = db.query(models.User).filter(models.User.id == user_id).first()
    if not user:
        raise HTTPException(status_code=404, detail="User not found")
    return user
