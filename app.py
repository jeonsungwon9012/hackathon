import sqlite3
import re 
import random 
import string 
from annotated_types import doc
from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, session, abort
from flask_login import LoginManager, UserMixin, login_user, logout_user, login_required, current_user
from flask_bcrypt import Bcrypt
from groq import Groq
import os
from uuid import uuid4  # 서버 부팅 ID 생성을 위해 필요
from pymongo import MongoClient
from datetime import datetime
from bson.objectid import ObjectId
from dotenv import load_dotenv

load_dotenv()

# --- 1. 초기 설정 및 객체 생성 ---
app = Flask(__name__)
app.config['SECRET_KEY'] = 'your_super_secret_key_12345'
bcrypt = Bcrypt(app)
login_manager = LoginManager(app)
login_manager.login_view = 'login'
login_manager.login_message = None 
login_manager.login_message_category = 'info'

DATABASE = 'user_data.db'
email_verification_codes = {}

# --- 2. 사용자 모델 및 DB 함수 ---

class User(UserMixin):
    def __init__(self, id, username, password_hash, nickname, student_type):
        self.id = id
        self.username = username
        self.password_hash = password_hash
        self.nickname = nickname
        self.student_type = student_type

def init_db():
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            nickname TEXT UNIQUE,
            student_type TEXT
        )
    ''')
    conn.commit()
    
    
    cursor.execute(
        '''
        CREATE TABLE IF NOT EXISTS posts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            title TEXT NOT NULL,
            content TEXT NOT NULL,
            category TEXT,
            board_type TEXT NOT NULL,
            author_id INTEGER NOT NULL,
            author_nickname TEXT NOT NULL,
            views INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (author_id) REFERENCES users (id)
        )
        '''
    )
    

@login_manager.user_loader
def load_user(user_id):
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT id, username, password_hash, nickname, student_type FROM users WHERE id = ?", (user_id,))
    user_data = cursor.fetchone()
    conn.close()
    if user_data:
        user = User(
            id=user_data[0], 
            username=user_data[1], 
            password_hash=user_data[2], 
            nickname=user_data[3] or '', 
            student_type=user_data[4] or ''
        )
        return user
    return None

init_db()

# --- 3. 유효성 검사 함수 ---

def validate_password_policy(password):
    if len(password) < 10:
        return "비밀번호는 최소 10자 이상이어야 합니다."
    if not re.search(r'[a-zA-Z]', password):
        return "비밀번호는 영문을 포함해야 합니다."
    if not re.search(r'[0-9]', password):
        return "비밀번호는 숫자를 포함해야 합니다."
    if not re.search(r'[!@#$%^&*()_+=-]', password):
        return "비밀번호는 특수문자(!@#$%^&* 등)를 포함해야 합니다."
    return None

# --- 4. AJAX 라우트 (아이디 중복 확인) ---
@app.route('/check_username', methods=['POST'])
def check_username():
    username = request.json.get('username')
    
    if not (8 <= len(username) <= 10):
        return jsonify({'available': False, 'message': f'아이디는 8~10자여야 합니다. (현재 {len(username)}자)'})
        
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
    existing_user = cursor.fetchone()
    conn.close()

    if existing_user:
        return jsonify({'available': False, 'message': '사용 불가능한 아이디입니다. (중복)'})
    else:
        return jsonify({'available': True, 'message': '사용 가능한 아이디입니다!'})

# --- 5. AJAX 라우트 (이메일 인증) ---

@app.route('/send_verification_code', methods=['POST'])
def send_verification_code():
    email = request.json.get('email')
    
    if not re.match(r"[^@]+@[^@]+\.[^@]+", email):
        return jsonify({'success': False, 'message': '유효하지 않은 이메일 형식입니다.'})
        
    code = ''.join(random.choices(string.digits, k=6))
    email_verification_codes[email] = code
    
    print(f"--- [TEST] 이메일 인증 코드 ({email}): {code} ---") 
    
    return jsonify({'success': True, 'message': '인증 코드를 발송했습니다. (서버 콘솔을 확인하세요)'})

@app.route('/verify_code', methods=['POST'])
def verify_code():
    email = request.json.get('email')
    code = request.json.get('code')
    
    if email in email_verification_codes and email_verification_codes[email] == code:
        del email_verification_codes[email]
        session['email_verified'] = email
        return jsonify({'success': True, 'message': '이메일 인증에 성공했습니다!'})
    else:
        return jsonify({'success': False, 'message': '인증 코드가 일치하지 않거나 만료되었습니다.'})

# --- 6. 라우팅 함수 (회원가입) ---
@app.route('/register', methods=['GET', 'POST'])
def register():
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('email')
        agreed_terms = request.form.get('agreed_terms')
        agreed_age = request.form.get('agreed_age')

        if not agreed_terms or not agreed_age:
            flash('서비스 약관 및 만 14세 이상 동의는 필수입니다.', 'danger')
            return render_template('register.html')
        if 'email_verified' not in session or session.pop('email_verified', None) != email:
            flash('이메일 본인인증을 완료해야 합니다.', 'danger')
            return render_template('register.html')
        if not (8 <= len(username) <= 10):
            flash('아이디는 8자리 이상 10자리 이하여야 합니다.', 'danger')
            return render_template('register.html')
        password_error = validate_password_policy(password)
        if password_error:
            flash(password_error, 'danger')
            return render_template('register.html')
        
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
        existing_user = cursor.fetchone()
        
        if existing_user:
            conn.close()
            flash('이미 존재하는 아이디입니다. 다시 확인해 주세요.', 'danger')
            return render_template('register.html')
            
        hashed_password = bcrypt.generate_password_hash(password).decode('utf-8')
        
        try:
            cursor.execute("INSERT INTO users (username, password_hash) VALUES (?, ?)", 
                           (username, hashed_password))
            
            new_user_id = cursor.lastrowid
            conn.commit()
            
            session['new_user_id_for_setup'] = new_user_id
            
            return redirect(url_for('setup_profile'))
        
        except Exception as e:
            flash(f'회원가입 중 알 수 없는 오류가 발생했습니다: {e}', 'danger') 
        finally:
            conn.close()
            
    return render_template('register.html')

# --- 7. AJAX 닉네임 중복 확인 라우트 ---
@app.route('/check_nickname', methods=['POST'])
def check_nickname():
    nickname = request.json.get('nickname')
    
    if not (1 <= len(nickname) <= 8):
        return jsonify({'available': False, 'message': f'닉네임은 1~8자여야 합니다. (현재 {len(nickname)}자)'})
        
    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    cursor.execute("SELECT 1 FROM users WHERE nickname = ?", (nickname,))
    existing_nickname = cursor.fetchone()
    conn.close()

    if existing_nickname:
        return jsonify({'available': False, 'message': '사용 불가능한 닉네임입니다. (중복)'})
    else:
        return jsonify({'available': True, 'message': '사용 가능한 닉네임입니다!'})

# --- 8. 프로필 설정 라우트 (수정) ---
@app.route('/setup_profile', methods=['GET', 'POST'])
@login_required # [수정] 로그인이 필요한 페이지로 명시
def setup_profile():
    # [수정] @login_required가 있으므로, 인증된 current_user.id를 바로 사용
    # 신규 가입자든, 기존 유저든 이 페이지에 접근 가능
    user_id_to_setup = current_user.id
    
    # 템플릿에 전달할 기존 값
    current_nickname = current_user.nickname
    current_type = current_user.student_type

    if request.method == 'POST':
        nickname = request.form.get('nickname')
        student_type = request.form.get('student_type') # 'secondary' 또는 'university'

        # 유효성 검사 (닉네임 길이)
        if not (1 <= len(nickname) <= 8):
            flash('닉네임은 1~8자여야 합니다.', 'danger')
            return render_template('setup_profile.html', current_nickname=nickname, current_type=student_type)
            
        # 유효성 검사 (학생 유형 선택)
        if student_type not in ['secondary', 'university']:
            flash('학생 유형을 선택해 주세요.', 'danger')
            return render_template('setup_profile.html', current_nickname=nickname, current_type=student_type)

        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()

        try:
            # 닉네임 중복 최종 검사 (자기 자신 닉네임은 제외)
            cursor.execute("SELECT 1 FROM users WHERE nickname = ? AND id != ?", (nickname, user_id_to_setup))
            if cursor.fetchone():
                flash('이미 사용 중인 닉네임입니다. 다른 닉네임을 입력해 주세요.', 'danger')
                return render_template('setup_profile.html', current_nickname=nickname, current_type=student_type)

            # DB에 닉네임과 학생 유형 업데이트
            cursor.execute("UPDATE users SET nickname = ?, student_type = ? WHERE id = ?", 
                           (nickname, student_type, user_id_to_setup))
            conn.commit()

            # 설정 완료 후 세션 정리
            session.pop('new_user_id_for_setup', None)
            
            # [수정] 프로필 설정/수정 완료 후 '회원정보(대시보드)' 페이지로 이동
            # flash(f'{nickname}님, 프로필이 수정되었습니다.', 'success') # <-- [수정] 이 부분을 주석 처리
            return redirect(url_for('dashboard'))

        except Exception as e:
            flash(f'프로필 설정 중 오류가 발생했습니다: {e}', 'danger')
        finally:
            conn.close()
            
    # GET 요청 시 (페이지 첫 로드)
    return render_template('setup_profile.html', current_nickname=current_nickname, current_type=current_type)

# ------------------------------

# --- 9. 라우팅 함수 (로그인) ---
@app.route('/login', methods=['GET', 'POST'])
def login():
    if current_user.is_authenticated:
        return redirect(url_for('home'))

    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        
        conn = sqlite3.connect(DATABASE)
        cursor = conn.cursor()
        cursor.execute("SELECT id, username, password_hash, nickname, student_type FROM users WHERE username = ?", (username,))
        user_data = cursor.fetchone()
        conn.close()

        if user_data:
            user = User(
                id=user_data[0], 
                username=user_data[1], 
                password_hash=user_data[2], 
                nickname=user_data[3] or '', 
                student_type=user_data[4] or ''
            )
            
            if bcrypt.check_password_hash(user.password_hash, password):
                login_user(user, remember=True)
                
                if not user.nickname:
                    return redirect(url_for('setup_profile'))
                
                next_page = request.args.get('next')
                return redirect(next_page or url_for('home'))
            else:
                return render_template('login.html', 
                                       error_pw='비밀번호가 일치하지 않습니다.', 
                                       username_val=username)
        else:
            return render_template('login.html', 
                                   error_user='존재하지 않는 사용자 이름입니다.', 
                                   username_val=username)
            
    return render_template('login.html')

# --- 10. 라우팅 함수 (로그아웃, 홈, 대시보드) ---
@app.route('/logout')
@login_required 
def logout():
    logout_user()
    return redirect(url_for('home'))

@app.route('/')
@app.route('/home')
def home():
    # [수정] 로그인 상태일 때만 닉네임 검사
    if current_user.is_authenticated:
        if not current_user.nickname:
            return redirect(url_for('setup_profile'))
    
    return render_template('index.html') 

@app.route('/dashboard')
@login_required 
def dashboard():
    if not current_user.nickname:
        return redirect(url_for('setup_profile'))
        
    return render_template('dashboard.html')
# 1. 게시판 ㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡ

MONGO_URL = "mongodb+srv://newdayoung23_db_user:y6n0WPfSFr4IQGzU@cluster0.24qfz7n.mongodb.net/?appName=Cluster0"
DB_NAME = "school_community_db"
QUESTION_COLLECTION = "question_posts"

db = None

def init_mongo():
    global db
    try:
        client = MongoClient(
            MONGO_URL,
            serverSelectionTimeoutMS=5000,  # 5초 안에 연결 안 되면 실패
        )
        client.server_info()  # 연결 테스트
        db = client[DB_NAME]
        print("MongoDB 연결 완료")

        # 인덱스 (질문 게시판 용)
        db[QUESTION_COLLECTION].create_index(
            [("school_type", 1), ("created_at", -1)]
        )
        db[QUESTION_COLLECTION].create_index(
            [("likes", -1), ("views", -1)]
        )
    except Exception as e:
        print("MongoDB 연결 실패:", e)
        db = None

init_mongo()


def ensure_db():
    if db is None:
        abort(500, description="데이터베이스에 연결할 수 없습니다.")


# ====== 간단 테스트 라우트 ======
@app.route("/ping")
def ping():
    return "ok"


# =========================
#   메인 게시판 (일반 게시판)
# =========================
@app.route("/community", methods=["GET"])
def show_board():
    ensure_db()

    q = request.args.get("q")
    field = request.args.get("field", "title_content")

    conditions = []

    # 필드별 검색 조건
    if q:
        if field == "title_content":
            conditions.append(
                {
                    "$or": [
                        {"title": {"$regex": q, "$options": "i"}},
                        {"content": {"$regex": q, "$options": "i"}},
                    ]
                }
            )
        elif field == "title":
            conditions.append({"title": {"$regex": q, "$options": "i"}})
        elif field == "content":
            conditions.append({"content": {"$regex": q, "$options": "i"}})
        elif field == "author":
            conditions.append({"author": {"$regex": q, "$options": "i"}})

    # 말머리 필터 (일반 / 공지)
    if field == "category_general":
        conditions.append({"category": "일반"})
        if q:
            conditions.append(
                {
                    "$or": [
                        {"title": {"$regex": q, "$options": "i"}},
                        {"content": {"$regex": q, "$options": "i"}},
                    ]
                }
            )
    elif field == "category_notice":
        conditions.append({"category": "공지"})
        if q:
            conditions.append(
                {
                    "$or": [
                        {"title": {"$regex": q, "$options": "i"}},
                        {"content": {"$regex": q, "$options": "i"}},
                    ]
                }
            )

    # conditions를 실제 MongoDB query로 변환
    if not conditions:
        query = {}
    elif len(conditions) == 1:
        query = conditions[0]
    else:
        query = {"$and": conditions}

    cursor = db.posts.find(query).sort("created_at", -1)
    posts_raw = list(cursor.limit(200))

    posts = []
    for post in posts_raw:
        created_at = post.get("created_at")
        if isinstance(created_at, datetime):
            created_str = created_at.strftime("%y.%m.%d")
        else:
            created_str = str(created_at)

        comments = post.get("comments", [])
        comment_count = len(comments)

        posts.append(
            {
                "id": str(post["_id"]),
                "title": post.get("title", ""),
                "author": post.get("author", ""),
                "content": post.get("content", ""),
                "category": post.get("category", "일반"),
                "created_at": created_str,
                "views": post.get("views", 0),
                "likes": post.get("likes", 0),
                "comment_count": comment_count,
            }
        )

    return render_template(
        "community.html",
        posts=posts,
        q=q,
        field=field,
    )

# 글쓰기 페이지
@app.route("/write", methods=["GET"])
def write_page():
    return render_template("write.html")


# 글 작성
@app.route("/create", methods=["POST"])
def create_post():
    ensure_db()

    title = request.form.get("title")
    author = request.form.get("author")
    content = request.form.get("content")
    category = request.form.get("category", "일반")

    if not (title and author and content):
        abort(400, description="필수 항목이 누락되었습니다.")

    doc = {
        "title": title,
        "author": author,
        "content": content,
        "category": category,
        "created_at": datetime.utcnow(),
        "views": 0,
        "likes": 0,
        "comments": [],
    }
    db.posts.insert_one(doc)
    return redirect(url_for("show_board"))


# 글 상세 페이지 (조회수 +1)
@app.route("/post/<post_id>", methods=["GET"])
def show_post(post_id: str):
    ensure_db()
    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(400, description="잘못된 게시글 ID입니다.")

    post = db.posts.find_one({"_id": oid})
    if not post:
        abort(404, description="게시글을 찾을 수 없습니다.")

    # 조회수 증가
    db.posts.update_one({"_id": oid}, {"$inc": {"views": 1}})
    views = post.get("views", 0) + 1

    created_at = post.get("created_at")
    if isinstance(created_at, datetime):
        created_str = created_at.strftime("%Y-%m-%d %H:%M")
    else:
        created_str = str(created_at)

    comments_raw = post.get("comments", [])
    comments = []
    for c in comments_raw:
        c_created = c.get("created_at")
        if isinstance(c_created, datetime):
            c_created_str = c_created.strftime("%Y-%m-%d %H:%M")
        else:
            c_created_str = str(c_created)
        comments.append(
            {
                "commenter": c.get("commenter", ""),
                "content": c.get("content", ""),
                "created_at": c_created_str,
            }
        )

    post_data = {
        "id": post_id,
        "title": post.get("title", ""),
        "author": post.get("author", ""),
        "content": post.get("content", ""),
        "category": post.get("category", "일반"),
        "created_at": created_str,
        "views": views,
        "likes": post.get("likes", 0),
    }

    return render_template(
        "detail.html",
        post=post_data,
        comments=comments,
    )


# 댓글 작성
'''
@app.route("/post/<post_id>/comment", methods=["POST"])
def add_comment(post_id: str):
    ensure_db()

    commenter = request.form.get("commenter")
    content = request.form.get("content")

    if not (commenter and content):
        abort(400, description="댓글 작성자와 내용을 입력하세요.")

    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(400, description="잘못된 게시글 ID입니다.")

    comment_doc = {
        "commenter": commenter,
        "content": content,
        "created_at": datetime.utcnow(),
    }

    result = db.posts.update_one(
        {"_id": oid},
        {"$push": {"comments": comment_doc}},
    )

    if result.matched_count == 0:
        abort(404, description="게시글을 찾을 수 없습니다.")

    return redirect(url_for("show_post", post_id=post_id))
@app.route("/post/<post_id>/like", methods=["POST"])

def like_post(post_id: str):
    ensure_db()
    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(400, description="잘못된 게시글 ID입니다.")

    db.posts.update_one(
        {"_id": oid},
        {"$inc": {"likes": 1}},
    )

    return redirect(url_for("show_post", post_id=post_id))
'''
# 글 삭제
@app.route("/delete/<post_id>", methods=["POST"])
def delete_post(post_id: str):
    ensure_db()
    try:
        oid = ObjectId(post_id)
    except Exception:
        abort(400, description="잘못된 게시글 ID입니다.")

    db.posts.delete_one({"_id": oid})
    return redirect(url_for("show_board"))


# 2. 전공/질문 ㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡ

# =========================
#   전공/질문 게시판
# =========================
@app.route("/questions")
@login_required
def questions():
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))
    return render_template("questions.html")


# --- 12. 중고등학생 게시판 목록 ---
@app.route("/secondary_board")
@login_required
def secondary_board():
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, title, author_nickname, views,
               strftime('%Y.%m.%d', created_at) as date
        FROM posts
        WHERE board_type = 'secondary'
        ORDER BY created_at DESC
        """
    )
    posts = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, title, views
        FROM posts
        WHERE board_type = 'secondary'
        ORDER BY views DESC
        LIMIT 5
        """
    )
    popular_posts = cursor.fetchall()

    conn.close()

    return render_template(
        "secondary_board.html",
        posts=posts,
        popular_posts=popular_posts,
    )


# --- 13. 대학생 게시판 목록 ---
@app.route("/university_board")
@login_required
def university_board():
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, title, author_nickname, views,
               strftime('%Y.%m.%d', created_at) as date
        FROM posts
        WHERE board_type = 'university'
        ORDER BY created_at DESC
        """
    )
    posts = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, title, views
        FROM posts
        WHERE board_type = 'university'
        ORDER BY views DESC
        LIMIT 5
        """
    )
    popular_posts = cursor.fetchall()

    conn.close()

    return render_template(
        "university_board.html",
        posts=posts,
        popular_posts=popular_posts,
    )


# --- 14. 학생 커뮤니티 메인 게시판 (지금은 DB만 연결) ---
@app.route("/community_board")
@login_required
def community_board():
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    cursor.execute(
        """
        SELECT id, title, category, author_nickname, views,
               strftime('%Y.%m.%d', created_at) as date
        FROM posts
        WHERE board_type = 'community'
        ORDER BY created_at DESC
        """
    )
    posts = cursor.fetchall()

    cursor.execute(
        """
        SELECT id, title, views
        FROM posts
        WHERE board_type = 'community'
        ORDER BY views DESC
        LIMIT 5
        """
    )
    popular_posts = cursor.fetchall()

    conn.close()

    return render_template(
        "community_board.html",
        posts=posts,
        popular_posts=popular_posts,
    )


# --- 15. 게시글 상세 (중고등학생) ---
@app.route("/secondary_post/<int:post_id>")
@login_required
def secondary_post(post_id):
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    try:
        cursor.execute(
            "UPDATE posts SET views = views + 1 WHERE id = ? AND board_type = 'secondary'",
            (post_id,),
        )
        conn.commit()

        cursor.execute(
            """
            SELECT id, title, content, category, author_nickname,
                   views, strftime('%Y.%m.%d %H:%M', created_at) as created_at
            FROM posts
            WHERE id = ? AND board_type = 'secondary'
            """,
            (post_id,),
        )
        row = cursor.fetchone()

        cursor.execute(
            """
            SELECT author_nickname, content,
                   strftime('%Y.%m.%d %H:%M', created_at) as created_at
            FROM comments
            WHERE post_id = ? AND board_type = 'secondary'
            ORDER BY created_at ASC
            """,
            (post_id,),
        )
        comments_rows = cursor.fetchall()
    finally:
        conn.close()

    if not row:
        flash("게시글을 찾을 수 없습니다.", "danger")
        return redirect(url_for("secondary_board"))

    post = {
        "id": row[0],
        "title": row[1],
        "content": row[2],
        "category": row[3],
        "author": row[4],
        "views": row[5],
        "created_at": row[6],
    }

    comments = [
        {
            "author": c[0],
            "content": c[1],
            "created_at": c[2],
        }
        for c in comments_rows
    ]

    return render_template("secondary_post.html", post=post, comments=comments)


# --- 16. 게시글 상세 (대학생) ---
@app.route("/university_post/<int:post_id>")
@login_required
def university_post(post_id):
    if not current_user.nickname:
        return redirect(url_for("setup_profile"))

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    try:
        cursor.execute(
            "UPDATE posts SET views = views + 1 WHERE id = ? AND board_type = 'university'",
            (post_id,),
        )
        conn.commit()

        cursor.execute(
            """
            SELECT id, title, content, category, author_nickname,
                   views, strftime('%Y.%m.%d %H:%M', created_at) as created_at
            FROM posts
            WHERE id = ? AND board_type = 'university'
            """,
            (post_id,),
        )
        row = cursor.fetchone()

        cursor.execute(
            """
            SELECT author_nickname, content,
                   strftime('%Y.%m.%d %H:%M', created_at) as created_at
            FROM comments
            WHERE post_id = ? AND board_type = 'university'
            ORDER BY created_at ASC
            """,
            (post_id,),
        )
        comments_rows = cursor.fetchall()
    finally:
        conn.close()

    if not row:
        flash("게시글을 찾을 수 없습니다.", "danger")
        return redirect(url_for("university_board"))

    post = {
        "id": row[0],
        "title": row[1],
        "content": row[2],
        "category": row[3],
        "author": row[4],
        "views": row[5],
        "created_at": row[6],
    }

    comments = [
        {
            "author": c[0],
            "content": c[1],
            "created_at": c[2],
        }
        for c in comments_rows
    ]

    return render_template("university_post.html", post=post, comments=comments)


# --- 17. 글 작성 API ---
@app.route("/api/write_post", methods=["POST"])
@login_required
def write_post():
    if not current_user.nickname:
        return jsonify(
            {"success": False, "message": "프로필을 설정해주세요."}
        )

    data = request.json
    title = data.get("title")
    content = data.get("content")
    category = data.get("category")
    board_type = data.get("board_type")

    if not title or not content or not board_type:
        return jsonify(
            {"success": False, "message": "제목과 내용을 입력해주세요."}
        )

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    try:
        cursor.execute(
            """
            INSERT INTO posts
            (title, content, category, board_type, author_id, author_nickname)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (
                title,
                content,
                category,
                board_type,
                current_user.id,
                current_user.nickname,
            ),
        )

        conn.commit()
        return jsonify(
            {"success": True, "message": "글이 작성되었습니다!"}
        )
    except Exception as e:
        return jsonify(
            {
                "success": False,
                "message": f"오류가 발생했습니다: {str(e)}",
            }
        )
    finally:
        conn.close()


# --- 18. 검색 API ---
@app.route("/api/search_posts", methods=["POST"])
@login_required
def search_posts():
    data = request.json
    search_term = data.get("search_term", "")
    search_type = data.get("search_type", "all")
    board_type = data.get("board_type")

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()

    if search_type == "title":
        query = """
            SELECT id, title, author_nickname, views,
                   strftime('%Y.%m.%d', created_at) as date
            FROM posts
            WHERE board_type = ? AND title LIKE ?
            ORDER BY created_at DESC
        """
    elif search_type == "content":
        query = """
            SELECT id, title, author_nickname, views,
                   strftime('%Y.%m.%d', created_at) as date
            FROM posts
            WHERE board_type = ? AND content LIKE ?
            ORDER BY created_at DESC
        """
    else:
        query = """
            SELECT id, title, author_nickname, views,
                   strftime('%Y.%m.%d', created_at) as date
            FROM posts
            WHERE board_type = ? AND (title LIKE ? OR content LIKE ?)
            ORDER BY created_at DESC
        """

    search_pattern = f"%{search_term}%"

    if search_type == "all":
        cursor.execute(query, (board_type, search_pattern, search_pattern))
    else:
        cursor.execute(query, (board_type, search_pattern))

    posts = cursor.fetchall()
    conn.close()

    posts_list = [
        {
            "id": post[0],
            "title": post[1],
            "author": post[2],
            "views": post[3],
            "date": post[4],
        }
        for post in posts
    ]

    return jsonify({"success": True, "posts": posts_list})


# --- 19. 댓글 작성 API ---
@app.route("/api/add_comment", methods=["POST"])
@login_required
def add_comment():
    data = request.json
    post_id = data.get("post_id")
    board_type = data.get("board_type")
    content = (data.get("content") or "").strip()

    if not content:
        return jsonify(
            {"success": False, "message": "댓글 내용을 입력해주세요."}
        )

    conn = sqlite3.connect(DATABASE)
    cursor = conn.cursor()
    try:
        cursor.execute(
            """
            INSERT INTO comments (post_id, author_nickname, content, board_type)
            VALUES (?, ?, ?, ?)
            """,
            (post_id, current_user.nickname, content, board_type),
        )
        conn.commit()

        cursor.execute(
            """
            SELECT strftime('%Y.%m.%d %H:%M', created_at)
            FROM comments
            WHERE rowid = last_insert_rowid()
            """
        )
        created_at = cursor.fetchone()[0]

        return jsonify(
            {
                "success": True,
                "message": "댓글이 등록되었습니다.",
                "comment": {
                    "author": current_user.nickname,
                    "content": content,
                    "created_at": created_at,
                },
            }
        )
    except Exception as e:
        return jsonify(
            {
                "success": False,
                "message": f"댓글 등록 중 오류가 발생했습니다: {e}",
            }
        )
    finally:
        conn.close()

# 3. 장터 ㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡ

# 4. ai ㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡ
# --- [새로운 라우트 추가] ---

# -------------------------------------------------------------
# 🟦 1. AI 전용 서버 부팅 ID
#     - 서버가 재시작되면 AI_APP_BOOT_ID가 새로 생성됨
#     - 브라우저 세션에 저장된 boot_id와 다르면 대화 초기화
# -------------------------------------------------------------
AI_APP_BOOT_ID = str(uuid4())

key = os.getenv("GROQ_API_KEY")
# -------------------------------------------------------------
# 🟦 2. Groq API 클라이언트 생성 (AI 전용)
# -------------------------------------------------------------
ai_client = Groq(
    api_key=os.environ.get("GROQ_API_KEY", key)
)


# -------------------------------------------------------------
# 🟦 3. AI: Groq 한국어 학습 도우미에게 질문하는 함수
#     - 상태: output
# -------------------------------------------------------------
def ai_ask_groq_korean_tutor(user_message: str) -> str:
    """사용자 메시지를 Groq 한국어 학습 도우미 모델에 보내고, 답변을 받아온다."""

    # 혹시 모를 타입 문제 방지용
    if user_message is None:
        user_message = ""
    user_message = str(user_message)

    print("\n====== [AI] Groq 요청 시작 ======")
    print(f"[USER 질문] {user_message!r}")  # repr로 타입 확인하기 좋게

    response = ai_client.chat.completions.create(
        model="openai/gpt-oss-120b",  # 네가 쓰는 모델명 그대로
        messages=[
            {
                "role": "system",
                "content": (
                    "너는 0zip의 zero라는 AI야. "                    
                    "너는 한국어만 사용해. "
                    "항상 존댓말을 사용하고, 개념을 쉽게 설명해줘. "
                    "프로그래밍, 수학, 영어, 공부 방법 등에 대해 질문하면 "
                    "친절한 선배처럼 차근차근 설명해줘. "
                ),
            },
            {
                "role": "user",
                "content": user_message,
            },
        ],
        temperature=0.4,
        max_tokens=1024,
    )

    raw_answer = response.choices[0].message.content or ""
    answer = str(raw_answer).strip()

    print(f"[AI 답변] {answer!r}")
    print("====== [AI] Groq 요청 끝 ======\n")

    return answer

# -------------------------------------------------------------
# 🟦 4. AI: 첫 접속 시 표시할 자기소개/안내 메시지
#     - 상태: start
# -------------------------------------------------------------
def ai_get_intro_message() -> str:
    """AI 챗봇 페이지에 처음 접속했을 때 보여줄 안내 문구."""
    # 닉네임이 있으면 닉네임, 없으면 '사용자'로 표시
    if current_user.is_authenticated and current_user.nickname:
        name = current_user.nickname
    else:
        name = "사용자"

    return (
        f"<b>안녕하세요</b>, <b>{name}</b>님!\n"
        "저는 0zip의 zero입니다.\n\n"
        "먼저 아래 정보를 입력해주시면 더 정확하게 도와드릴 수 있어요.\n"
        "1) 현재 학습 단계 (예: 고등학교 3학년 / 대학교 2학년 수학과 / 취준생 등)\n"
        "2) 도움 받고자 하는 분야 / 과목\n"
        "3) 이번 대화의 목표 (시험 준비 / 개념 이해 / 과제 도움 등)\n"
    )


# -------------------------------------------------------------
# 🟦 5. AI: 현재 대화를 파일로 저장하는 임시 save 기능
#     - 상태: save
#     - 나중에 MongoDB 저장 로직으로 교체 예정
# -------------------------------------------------------------
def ai_save_conversation_to_file(conversation):
    """
    현재 세션의 대화 내용을 텍스트 파일로 저장하는 임시 함수.
    나중에 MongoDB를 붙일 때 이 부분만 교체하면 됨.
    """
    if not conversation:
        print("[AI SAVE] 저장할 대화가 없습니다.")
        return

    filename = "ai_saved_conversations.txt"

    print(f"[AI SAVE] 대화를 파일에 저장합니다 → {filename}")

    with open(filename, "a", encoding="utf-8") as f:
        f.write("\n" + "=" * 60 + "\n")
        f.write("새로운 대화 세션 저장\n")
        for msg in conversation:
            role = "사용자" if msg["role"] == "user" else "AI"
            f.write(f"[{role}] {msg['content']}\n")

    print("[AI SAVE] 저장 완료")

# -------------------------------------------------------------
# 🟦 7. AI 챗봇 페이지 라우트 (/ai)
#     상태 흐름:
#       1) start  → AI 자기소개 (intro)
#       2) input  → 사용자 입력 대기 (Enter 전송, Shift+Enter 줄바꿈)
#       3) output → AI가 답변 생성 후 대화에 추가
#       4) reset  → 대화 초기화 후 다시 start → intro
#       5) save   → 현재 대화를 파일(또는 나중엔 MongoDB)에 저장
# -------------------------------------------------------------
@app.route('/ai_chat', methods=['GET', 'POST'])
@login_required
def ai_chat():
    """
    AI 학습 도우미와 대화를 나누는 페이지.
    세션에 'ai_conversation' 리스트 형태로 대화를 저장하고,
    'ai_state'로 현재 상태(start/input/output 등)를 관리한다.
    """

    # AI용 부팅 ID 검사
    session_ai_boot_id = session.get("ai_boot_id")

    if session_ai_boot_id != AI_APP_BOOT_ID:
        print("\n>>> [AI] 서버 재부팅 감지 → AI 대화 세션 초기화")
        session["ai_boot_id"] = AI_APP_BOOT_ID
        session["ai_conversation"] = []
        session["ai_state"] = "start"

    # 세션에서 현재까지의 AI 대화 및 상태 가져오기
    conversation = session.get("ai_conversation", [])
    ai_state = session.get("ai_state", "start")

    # ---------------------------------------------------------
    # GET 요청 처리
    # ---------------------------------------------------------
    if request.method == "GET":
        if not conversation:
            # start 상태: AI 자기소개
            intro_msg = ai_get_intro_message()
            print(">>> [AI] start 상태 → 자기소개 메시지 삽입")

            conversation.append({
                "role": "ai",
                "content": intro_msg
            })

            # intro가 끝났으니 이제 사용자의 input을 기다리는 상태
            ai_state = "input"

            session["ai_conversation"] = conversation
            session["ai_state"] = ai_state

        # ✅ GET 요청일 때 여기에서 반환
        return render_template("ai_chat.html", conversation=conversation, ai_state=ai_state)

    # ---------------------------------------------------------
    # POST 요청 처리
    # ---------------------------------------------------------
    if request.method == "POST":
        action = request.form.get("action", "").strip()

        # (1) reset: 대화를 완전히 초기화
        if action == "reset":
            print("\n>>> [AI] reset 이벤트 발생 → 대화 초기화 후 start 상태")

            conversation = []
            intro_msg = ai_get_intro_message()
            conversation.append({
                "role": "ai",
                "content": intro_msg
            })

            ai_state = "input"

            session["ai_conversation"] = conversation
            session["ai_state"] = ai_state

            return render_template("ai_chat.html", conversation=conversation, ai_state=ai_state)

        # (2) save: 현재 대화를 저장
        if action == "save":
            print("\n>>> [AI] save 이벤트 발생 → 현재 대화 저장 시도")
            ai_save_conversation_to_file(conversation)
            session["ai_conversation"] = conversation
            session["ai_state"] = ai_state
            return render_template("ai_chat.html", conversation=conversation, ai_state=ai_state)

        # (3) 일반 질문 처리
        user_message = request.form.get("user_message", "").strip()

        if user_message:
            ai_state = "input"
            print(f"\n>>> [AI] input 상태: 사용자 입력 → {user_message}")

            conversation.append({
                "role": "user",
                "content": user_message
            })

            try:
                print(">>> [AI] output 상태: Groq에 답변 요청")
                ai_reply = ai_ask_groq_korean_tutor(user_message)
            except Exception as e:
                ai_reply = f"오류가 발생했어요: {e}"
                print(f"[AI 오류] {e}")

            conversation.append({
                "role": "ai",
                "content": ai_reply
            })

            print(f">>> [AI] 대화 길이: {len(conversation)} 메시지")
            ai_state = "input"

        session["ai_conversation"] = conversation
        session["ai_state"] = ai_state

        return render_template("ai_chat.html", conversation=conversation, ai_state=ai_state)
# ㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡㅡ

# --- 11. 앱 실행 ---
if __name__ == '__main__':
    app.run(debug=True)