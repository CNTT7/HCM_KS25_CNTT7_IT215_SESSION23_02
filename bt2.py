# Dưới đây là phần phân tích chi tiết 4 lỗ hổng hệ thống và mã nguồn Python đã được tối ưu, sửa lỗi hoàn chỉnh theo đúng các quy tắc nghiệp vụ.

# PHẦN 1: PHÁT HIỆN VÀ PHÂN TÍCH LỖ HỔNG
# 1. Các lỗi bảo mật và logic trong hiện trường
# Lỗi 1: Điều kiện phân quyền sai trong require_admin()

# Chỉ ra code lỗi: if current_user["role"] == "admin" or current_user["is_active"]:

# Phân tích: Toán tử or khiến cho bất kỳ tài khoản nào đang hoạt động (is_active == True) đều pass qua câu lệnh if, bất kể họ có role là user hay admin. Điều này làm vô hiệu hóa hoàn toàn cơ chế phân quyền (Role-Based Access Control).

# Test case chứng minh: Gọi DELETE /admin/courses/1 với Authorization: Bearer user-token. Kết quả thực tế trả về 200 OK thay vì 403 Forbidden.

# Lỗi 2: Middleware ép buộc Authorization header trên TOÀN BỘ Request

# Chỉ ra code lỗi: if "authorization" not in request.headers: return JSONResponse(...)

# Phân tích: Middleware can thiệp vào tất cả luồng HTTP Request trước khi đến Endpoint. Do kiểm tra thô sơ "authorization" not in request.headers, bất kỳ public route nào (như /health) không gửi header này đều bị đánh văng lập tức với lỗi 401.

# Test case chứng minh: Gọi GET /health (không kèm token). Kết quả thực tế trả về 401 Unauthorized thay vì 200 OK.

# Lỗi 3: Middleware chặn CORS Preflight Request (OPTIONS)

# Chỉ ra code lỗi: Đoạn kiểm tra authorization trong @app.middleware("http") chạy trước khi request đến được các handler.

# Phân tích: Theo chuẩn CORS của trình duyệt, các request có header tùy chỉnh (như Authorization) sẽ kích hoạt một preflight request bằng phương thức OPTIONS (không kèm Authorization header). Middleware hiện tại kiểm tra header trước, chặn sạch lệnh OPTIONS khiến trình duyệt báo lỗi CORS ở Frontend.

# Test case chứng minh: Gửi request OPTIONS /courses từ trình duyệt. Kết quả thực tế trả về 401 Unauthorized từ Middleware.

# Lỗi 4: Cấu hình CORS quá dễ dắt (allow_origins=["*"])

# Chỉ ra code lỗi: allow_origins=["*"] trong CORSMiddleware.

# Phân tích: Cấu hình cho phép mọi trang web lạ trên Internet gửi request và truy cập dữ liệu từ API này, vi phạm yêu cầu chỉ cho phép 2 tên miền Frontend cố định (http://localhost:3000 và http://localhost:5173).

# Test case chứng minh: Trình duyệt gửi request từ Origin [https://unknown-website.com](https://unknown-website.com). Hệ thống vẫn trả về header Access-Control-Allow-Origin: * thay vì từ chối.


from fastapi import Depends, FastAPI, HTTPException, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.security import OAuth2PasswordBearer

app = FastAPI()

# 1. Cấu hình CORS chính xác - Chỉ chấp nhận 2 domain được chỉ định
ALLOWED_ORIGINS = [
    "http://localhost:3000",
    "http://localhost:5173",
]

app.add_middleware(
    CORSMiddleware,
    allow_origins=ALLOWED_ORIGINS,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="login")

TOKENS = {
    "admin-token": {
        "username": "admin01",
        "role": "admin",
        "is_active": True,
    },
    "user-token": {
        "username": "student01",
        "role": "user",
        "is_active": True,
    },
    "locked-token": {
        "username": "locked01",
        "role": "user",
        "is_active": False,
    },
}


# 2. Sửa Middleware: Bỏ qua OPTIONS request và Public Endpoints
@app.middleware("http")
async def custom_system_middleware(request: Request, call_next):
    # Danh sách các endpoint không bắt buộc xác thực
    public_paths = ["/health", "/docs", "/openapi.json"]

    # Bỏ qua kiểm tra Authorization với phương thức OPTIONS (CORS Preflight) và Public Routes
    if request.method != "OPTIONS" and request.url.path not in public_paths:
        if "authorization" not in request.headers:
            return JSONResponse(
                status_code=status.HTTP_401_UNAUTHORIZED,
                content={"detail": "Authorization header is required"},
            )

    response = await call_next(request)
    # Thêm Custom Response Header theo yêu cầu
    response.headers["X-System-Name"] = "Learning Management System"
    return response


# 3. Dependency lấy User và kiểm tra trạng thái hoạt động (is_active)
def get_current_user(token: str = Depends(oauth2_scheme)):
    user = TOKENS.get(token)

    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token",
        )

    # Chặn tài khoản bị khóa
    if not user.get("is_active", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Inactive account",
        )

    return user


# 4. Dependency kiểm tra quyền Admin chính xác
def require_admin(current_user: dict = Depends(get_current_user)):
    # Bắt buộc role phải là 'admin'
    if current_user["role"] != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin permission required",
        )
    return current_user


# --- ENDPOINTS ---

@app.get("/health")
def health_check():
    return {"status": "UP"}


@app.get("/courses")
def get_courses(current_user: dict = Depends(get_current_user)):
    return {
        "items": [
            {"id": 1, "name": "FastAPI Basic"},
            {"id": 2, "name": "FastAPI Security"},
        ]
    }


@app.delete("/admin/courses/{course_id}")
def delete_course(
    course_id: int,
    current_user: dict = Depends(require_admin),
):
    return {
        "message": f"Course {course_id} has been deleted",
        "deleted_by": current_user["username"],
    }
