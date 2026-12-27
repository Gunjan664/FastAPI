from datetime import datetime, timedelta, timezone
import os

from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.security import OAuth2PasswordBearer, OAuth2PasswordRequestForm
import jwt
from passlib.context import CryptContext
from pydantic import BaseModel
from pymongo import MongoClient

load_dotenv()

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

SECRET_KEY = os.getenv("Secret_key")
if not SECRET_KEY:
    raise RuntimeError("Missing Secret_key in environment variables")

ALGORITHM = "HS256"
ACCESS_TOKEN_EXPIRE_MINUTES = 60

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")
pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

mongo_uri = os.getenv("mongo_uri")
cli = MongoClient(mongo_uri)

db = cli.college
department_collection = db.Department
student_collection = db.Student
user_collection = db.User


def create_access_token(data: dict) -> str:
    to_encode = data.copy()
    expire = datetime.now(timezone.utc) + timedelta(minutes=ACCESS_TOKEN_EXPIRE_MINUTES)
    to_encode.update({"exp": expire})
    return jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)


def hash_password(password: str) -> str:
    return pwd_context.hash(password)


class NewStudent(BaseModel):
    name: str
    roll_no: int
    course: str


class NewDepartment(BaseModel):
    courseName: str
    courseCode: str


class NewUser(BaseModel):
    username: str
    password: str
    role: str


@app.get("/")
def root():
    return {"Message": "Welcome to College API"}


@app.get("/departments")
def get_departments():
    departments = list(department_collection.find({}, {"_id": 0, "courseCode": 0}))
    return {"total": len(departments), "departments": departments}


@app.get("/students")
def get_student():
    students = list(student_collection.find({}, {"_id": 0}))
    return {"total students": len(students), "Students": students}


@app.post("/student")
def add_student(student: NewStudent):
    student_collection.insert_one(student.model_dump())
    return {"message": "Student Added", "Added_Student": student.name}


@app.post("/departments")
def add_departments(department: NewDepartment):
    department_collection.insert_one(department.model_dump())
    return {"message": "department Added", "Added_department": department.courseName}


@app.put("/student/{course}/{roll_no}")
def update_student(course: str, roll_no: int, student_update: NewStudent):
    update_data = student_update.model_dump()
    result = student_collection.update_one(
        {"course": course, "roll_no": roll_no},
        {"$set": update_data},
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No student exist with roll no {roll_no} in course {course}",
        )
    return {"message": "Student updated", "Updated": update_data}


@app.put("/department/{courseName}/{courseCode}")
def update_department(courseName: str, courseCode: str, department_update: NewDepartment):
    update_data = department_update.model_dump()
    result = department_collection.update_one(
        {"courseName": courseName, "courseCode": courseCode},
        {"$set": update_data},
    )
    if result.matched_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"No department exist with courseName {courseName} courseCode {courseCode}",
        )
    return {"message": "department updated", "Updated": update_data}


@app.delete("/department/{courseName}/{courseCode}")
def delete_department(courseName: str, courseCode: str):
    result = department_collection.delete_one(
        {"courseName": courseName, "courseCode": courseCode}
    )
    if result.deleted_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"{courseName} Department Doesnt exist",
        )
    return {"message": "Department deleted"}


@app.delete("/student/{course}/{roll_no}")
def delete_student(course: str, roll_no: int):
    result = student_collection.delete_one({"course": course, "roll_no": roll_no})
    if result.deleted_count == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"cannot delete student with roll no {roll_no} and course {course} doesn't exist",
        )
    return {"status": "deleted", "message": "student deleted"}


@app.post("/register", status_code=status.HTTP_201_CREATED)
def register_user(user: NewUser):
    if user.role not in ["admin", "student", "faculty"]:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cant register",
        )
    if user_collection.find_one({"username": user.username}):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username already exists",
        )
    user_dict = {
        "username": user.username,
        "password": hash_password(user.password),
        "role": user.role,
    }
    user_collection.insert_one(user_dict)
    return {"message": f"User {user.username} added"}


@app.post("/login")
def login(form_data: OAuth2PasswordRequestForm = Depends()):
    user = user_collection.find_one({"username": form_data.username})
    if not user or not pwd_context.verify(form_data.password, user["password"]):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Incorrect Username Or Password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    access_token = create_access_token(
        data={"sub": user["username"], "role": user["role"]}
    )
    return {"access_token": access_token, "token_type": "bearer"}
