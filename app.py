import os
import urllib.parse
import base64
import hashlib
import hmac
import json
import uuid
from collections import Counter
from datetime import datetime, timedelta
from functools import wraps

import jieba
import pymysql
from flask import Flask, flash, jsonify, redirect, render_template, request, session, url_for


app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "sk3010-meal-recommendation-demo")
JWT_SECRET = os.environ.get("JWT_SECRET", app.secret_key)

MYSQL_CONFIG = {
    "host": os.environ.get("MYSQL_HOST", "127.0.0.1"),
    "user": os.environ.get("MYSQL_USER", "root"),
    "password": os.environ.get("MYSQL_PASSWORD", "123456"),
    "database": os.environ.get("MYSQL_DATABASE", "meal_recommendation"),
    "charset": "utf8mb4",
}

DEMO_ACCOUNTS = {
    "merchant": {"username": "merchant", "password": "merchant123", "display": "商家运营端"},
    "admin": {"username": "admin", "password": "admin123", "display": "系统管理员"},
}

DEFAULT_PREFERENCES = {
    "categories": ["早茶点心", "经典烧腊"],
    "min_rating": 4,
    "scene": "午餐",
}


def get_db(dict_cursor=False):
    if dict_cursor:
        return pymysql.connect(cursorclass=pymysql.cursors.DictCursor, **MYSQL_CONFIG)
    return pymysql.connect(**MYSQL_CONFIG)


def fetch_all(sql, params=None):
    conn = get_db(True)
    try:
        with conn.cursor() as cursor:
            cursor.execute(sql, params or ())
            return cursor.fetchall()
    finally:
        conn.close()


def fetch_one(sql, params=None):
    rows = fetch_all(sql, params)
    return rows[0] if rows else None


def execute(sql, params=None):
    conn = get_db()
    try:
        with conn.cursor() as cursor:
            cursor.execute(sql, params or ())
        conn.commit()
    finally:
        conn.close()


def b64url_encode(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(data):
    padding = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode((data + padding).encode("ascii"))


def create_jwt(payload):
    header = {"alg": "HS256", "typ": "JWT"}
    body = dict(payload)
    body["iat"] = int(datetime.now().timestamp())
    body["exp"] = int((datetime.now() + timedelta(hours=8)).timestamp())
    signing_input = ".".join(
        [
            b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8")),
            b64url_encode(json.dumps(body, ensure_ascii=False, separators=(",", ":")).encode("utf-8")),
        ]
    )
    signature = hmac.new(JWT_SECRET.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
    return f"{signing_input}.{b64url_encode(signature)}"


def verify_jwt(token):
    try:
        header_b64, payload_b64, signature_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}"
        expected = b64url_encode(
            hmac.new(JWT_SECRET.encode("utf-8"), signing_input.encode("ascii"), hashlib.sha256).digest()
        )
        if not hmac.compare_digest(expected, signature_b64):
            return None
        payload = json.loads(b64url_decode(payload_b64).decode("utf-8"))
        if payload.get("exp", 0) < int(datetime.now().timestamp()):
            return None
        return payload
    except Exception:
        return None


def create_session(role, display_name, user_id=None, user_name=None):
    token = create_jwt({"role": role, "user_id": user_id, "user_name": user_name, "display_name": display_name})
    session.clear()
    session.update(
        {
            "role": role,
            "user_id": user_id,
            "user_name": user_name,
            "display_name": display_name,
            "jwt": token,
        }
    )
    return token


def init_web_tables():
    statements = [
        """
        CREATE TABLE IF NOT EXISTS web_user_preferences (
            user_id VARCHAR(100) PRIMARY KEY,
            categories VARCHAR(255),
            min_rating FLOAT,
            scene VARCHAR(50),
            updated_at DATETIME
        ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        """,
        """
        CREATE TABLE IF NOT EXISTS web_user_actions (
            id INT AUTO_INCREMENT PRIMARY KEY,
            user_id VARCHAR(100),
            meal_name VARCHAR(100),
            action_type VARCHAR(30),
            note VARCHAR(255),
            created_at DATETIME
        ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        """,
        """
        CREATE TABLE IF NOT EXISTS web_behavior_logs (
            id INT AUTO_INCREMENT PRIMARY KEY,
            role VARCHAR(30),
            user_id VARCHAR(100),
            action VARCHAR(80),
            target VARCHAR(160),
            detail VARCHAR(255),
            created_at DATETIME
        ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        """,
        """
        CREATE TABLE IF NOT EXISTS web_dish_overrides (
            meal_name VARCHAR(100) PRIMARY KEY,
            category VARCHAR(50),
            cover_url VARCHAR(255),
            status VARCHAR(30),
            updated_at DATETIME
        ) CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci
        """,
    ]
    for statement in statements:
        execute(statement)
    for table in ["web_user_preferences", "web_user_actions", "web_behavior_logs", "web_dish_overrides"]:
        execute(f"ALTER TABLE {table} CONVERT TO CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci")


def log_action(action, target="", detail="", role=None, user_id=None):
    try:
        execute(
            """
            INSERT INTO web_behavior_logs (role, user_id, action, target, detail, created_at)
            VALUES (%s, %s, %s, %s, %s, %s)
            """,
            (
                role or session.get("role"),
                user_id or session.get("user_id"),
                action,
                target,
                detail[:255] if detail else "",
                datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            ),
        )
    except Exception:
        pass


def login_required(role=None):
    def decorator(func):
        @wraps(func)
        def wrapper(*args, **kwargs):
            if "role" not in session:
                return redirect(url_for("login"))
            if role and session.get("role") != role:
                return redirect(url_for("dashboard"))
            return func(*args, **kwargs)

        return wrapper

    return decorator


def current_user():
    return {
        "role": session.get("role"),
        "user_id": session.get("user_id"),
        "user_name": session.get("user_name"),
        "display_name": session.get("display_name"),
        "jwt": session.get("jwt"),
    }


def resolve_user(user_ref):
    return fetch_one(
        """
        SELECT user_id, user_name
        FROM user_mapping
        WHERE user_id = %s OR user_name = %s
        LIMIT 1
        """,
        (user_ref, user_ref),
    )


def get_customer_users(limit=80):
    return fetch_all(
        """
        SELECT u.user_id, u.user_name, COUNT(r.id) AS rating_count, ROUND(AVG(r.rating), 2) AS avg_rating
        FROM user_mapping u
        LEFT JOIN user_meal_rating r ON u.user_id = r.user_id
        GROUP BY u.user_id, u.user_name
        ORDER BY rating_count DESC, u.user_name
        LIMIT %s
        """,
        (limit,),
    )


def normalize_score(value):
    return round(float(value), 2) if value is not None else 0


def get_als_recommendations(user_id, limit=20):
    rows = fetch_all(
        """
        SELECT
            a.meal_id,
            COALESCE(m.meal_name, a.meal_id) AS meal_name,
            COALESCE(m.category, '未分类') AS category,
            ROUND(a.predicted_rating, 2) AS score,
            a.recommend_type
        FROM als_recommendations a
        LEFT JOIN meal_mapping m ON a.meal_id = m.meal_id
        WHERE a.user_id = %s AND a.recommend_type = 'BPR'
        ORDER BY a.predicted_rating DESC
        LIMIT %s
        """,
        (user_id, limit),
    )
    if rows:
        return rows
    return fetch_all(
        """
        SELECT
            u.meal_id,
            COALESCE(m.meal_name, u.meal_id) AS meal_name,
            COALESCE(m.category, '未分类') AS category,
            ROUND(u.pred_rating, 2) AS score,
            'ALS' AS recommend_type
        FROM user_recommendations u
        LEFT JOIN meal_mapping m ON u.meal_id = m.meal_id
        WHERE u.user_id = %s
        ORDER BY u.pred_rating DESC
        LIMIT %s
        """,
        (user_id, limit),
    )


def get_popular_recommendations(limit=8):
    rows = fetch_all(
        """
        SELECT
            a.meal_id,
            COALESCE(m.meal_name, a.meal_id) AS meal_name,
            COALESCE(m.category, '未分类') AS category,
            ROUND(a.predicted_rating, 2) AS score,
            'POPULAR' AS recommend_type
        FROM als_recommendations a
        LEFT JOIN meal_mapping m ON a.meal_id = m.meal_id
        WHERE a.recommend_type = 'POPULAR'
        ORDER BY a.predicted_rating DESC
        LIMIT %s
        """,
        (limit,),
    )
    if rows:
        return rows
    return fetch_all(
        """
        SELECT
            meal_id,
            meal_name,
            category,
            ROUND(AVG(rating), 2) AS score,
            'POPULAR' AS recommend_type
        FROM user_meal_rating_with_names
        GROUP BY meal_id, meal_name, category
        HAVING COUNT(*) >= 5
        ORDER BY score DESC, COUNT(*) DESC
        LIMIT %s
        """,
        (limit,),
    )


def get_category_recommendations(user_id, limit=30):
    favorite = fetch_one(
        """
        SELECT m.category, ROUND(AVG(r.rating), 2) AS avg_rating, COUNT(*) AS cnt
        FROM user_meal_rating r
        JOIN meal_mapping m ON r.meal_id = m.meal_id
        WHERE r.user_id = %s
        GROUP BY m.category
        ORDER BY avg_rating DESC, cnt DESC
        LIMIT 1
        """,
        (user_id,),
    )
    if not favorite:
        return {"anchor": "全站热门菜系", "items": get_popular_recommendations(limit)}
    rows = fetch_all(
        """
        SELECT
            v.meal_id,
            v.meal_name,
            v.category,
            ROUND(AVG(v.rating), 2) AS score,
            'CATEGORY' AS recommend_type
        FROM user_meal_rating_with_names v
        WHERE v.category = %s
          AND v.meal_id NOT IN (
              SELECT meal_id FROM user_meal_rating WHERE user_id = %s
          )
        GROUP BY v.meal_id, v.meal_name, v.category
        HAVING COUNT(*) >= 3
        ORDER BY score DESC, COUNT(*) DESC
        LIMIT %s
        """,
        (favorite["category"], user_id, limit),
    )
    return {"anchor": favorite["category"], "items": rows}


def get_item_recommendations(user_id, limit=20):
    # 从 BPR Top 3 找 anchor（多 anchor 策略）
    anchors = fetch_all(
        """
        SELECT meal_id, predicted_rating
        FROM als_recommendations
        WHERE user_id = %s AND recommend_type = 'BPR'
        ORDER BY predicted_rating DESC
        LIMIT 3
        """,
        (user_id,),
    )
    if not anchors:
        return {"anchor": "暂无基准菜品", "items": []}
    
    # 从每个 anchor 找相似，合并去重
    all_items = []
    seen = set()
    anchor_names = []
    
    for anchor in anchors:
        meal_name = fetch_one("SELECT meal_name FROM meal_mapping WHERE meal_id = %s", (anchor["meal_id"],))
        if meal_name:
            anchor_names.append(meal_name["meal_name"])
        
        rows = fetch_all(
            """
            SELECT
                i.similar_meal_id AS meal_id,
                COALESCE(m.meal_name, i.similar_meal_id) AS meal_name,
                COALESCE(m.category, '未分类') AS category,
                ROUND(i.similarity, 3) AS score,
                'ITEM_SIMILAR' AS recommend_type
            FROM item_recommendations i
            LEFT JOIN meal_mapping m ON i.similar_meal_id = m.meal_id
            WHERE i.meal_id = %s
            ORDER BY i.similarity DESC
            LIMIT 8
            """,
            (anchor["meal_id"],),
        )
        for row in rows:
            if row["meal_id"] not in seen:
                seen.add(row["meal_id"])
                all_items.append(row)
    
    return {"anchor": "、".join(anchor_names[:3]), "items": all_items[:limit]}


def get_customer_history(user_id, limit=8):
    return fetch_all(
        """
        SELECT v.meal_name, v.category, v.rating, v.review_time, LEFT(COALESCE(v.review, ''), 80) AS review
        FROM user_meal_rating_with_names v
        WHERE v.user_id = %s
        ORDER BY v.id DESC
        LIMIT %s
        """,
        (user_id, limit),
    )


def get_user_preferences(user_id):
    row = fetch_one("SELECT categories, min_rating, scene FROM web_user_preferences WHERE user_id = %s", (user_id,))
    if not row:
        return DEFAULT_PREFERENCES
    if "?" in (row["categories"] or "") or "?" in (row["scene"] or ""):
        return DEFAULT_PREFERENCES
    categories = [item for item in (row["categories"] or "").split(",") if item]
    return {
        "categories": categories or DEFAULT_PREFERENCES["categories"],
        "min_rating": normalize_score(row["min_rating"] or DEFAULT_PREFERENCES["min_rating"]),
        "scene": row["scene"] or DEFAULT_PREFERENCES["scene"],
    }


def get_long_tail_recommendations(user_id, limit=20):
    preferences = get_user_preferences(user_id)
    min_rating = preferences.get("min_rating") or DEFAULT_PREFERENCES["min_rating"]
    history_categories = fetch_all(
        """
        SELECT m.category
        FROM user_meal_rating r
        JOIN meal_mapping m ON r.meal_id = m.meal_id
        WHERE r.user_id = %s
        GROUP BY m.category
        ORDER BY AVG(r.rating) DESC, COUNT(*) DESC
        LIMIT 3
        """,
        (user_id,),
    )
    categories = []
    for value in [row["category"] for row in history_categories] + preferences.get("categories", []):
        if value and value not in categories:
            categories.append(value)

    def query_long_tail(category_filter=True, relaxed=False):
        where = [
            """
            NOT EXISTS (
                SELECT 1 FROM user_meal_rating ur
                WHERE ur.user_id = %s AND ur.meal_id = v.meal_id
            )
            """
        ]
        params = [user_id]
        if category_filter and categories:
            placeholders = ",".join(["%s"] * len(categories))
            where.insert(0, f"v.category IN ({placeholders})")
            params = categories + params
        max_count = 35 if relaxed else 20
        sql = f"""
            SELECT
                v.meal_id,
                v.meal_name,
                v.category,
                ROUND(AVG(v.rating), 2) AS score,
                COUNT(*) AS review_count,
                'LONG_TAIL' AS recommend_type
            FROM user_meal_rating_with_names v
            WHERE {" AND ".join(where)}
            GROUP BY v.meal_id, v.meal_name, v.category
            HAVING AVG(v.rating) >= %s AND COUNT(*) BETWEEN 2 AND %s
            ORDER BY review_count ASC, score DESC
            LIMIT %s
        """
        return fetch_all(sql, params + [min_rating, max_count, limit])

    rows = query_long_tail(category_filter=True) if categories else []
    if not rows:
        rows = query_long_tail(category_filter=False)
    if not rows:
        rows = query_long_tail(category_filter=False, relaxed=True)
    return {"anchor": "、".join(categories[:2]) if categories else "全站小众高分", "items": rows}


def get_user_action_summary(user_id):
    rows = fetch_all(
        """
        SELECT action_type, COUNT(*) AS count
        FROM web_user_actions
        WHERE user_id = %s
        GROUP BY action_type
        """,
        (user_id,),
    )
    summary = {"browse": 0, "like": 0, "favorite": 0, "comment": 0}
    for row in rows:
        summary[row["action_type"]] = row["count"]
    return summary


def get_recent_logs(limit=20):
    return fetch_all(
        """
        SELECT role, user_id, action, target, detail, created_at
        FROM web_behavior_logs
        ORDER BY id DESC
        LIMIT %s
        """,
        (limit,),
    )


@app.route("/api/merchant/dish_report")
def merchant_dish_report():
    """商家端菜品分析报告（全平台数据）"""
    # Top 10 热销菜品
    top_dishes = fetch_all("""
        SELECT 
            m.meal_id,
            m.meal_name,
            m.category,
            COUNT(r.rating) as rating_count,
            ROUND(AVG(r.rating), 2) as avg_rating,
            SUM(CASE WHEN r.rating >= 4 THEN 1 ELSE 0 END) as positive_count,
            SUM(CASE WHEN r.rating <= 2 THEN 1 ELSE 0 END) as negative_count
        FROM meal_mapping m
        LEFT JOIN user_meal_rating r ON m.meal_id = r.meal_id
        GROUP BY m.meal_id, m.meal_name, m.category
        HAVING COUNT(r.rating) >= 5
        ORDER BY rating_count DESC, avg_rating DESC
        LIMIT 10
    """)
    
    # 评分分布
    rating_dist = fetch_all("""
        SELECT 
            FLOOR(rating) as rating_level,
            COUNT(*) as count
        FROM user_meal_rating
        GROUP BY FLOOR(rating)
        ORDER BY rating_level
    """)
    
    # 类别排行
    category_stats = fetch_all("""
        SELECT 
            m.category,
            COUNT(DISTINCT m.meal_id) as dish_count,
            COUNT(r.rating) as total_reviews,
            ROUND(AVG(r.rating), 2) as avg_rating
        FROM meal_mapping m
        LEFT JOIN user_meal_rating r ON m.meal_id = r.meal_id
        GROUP BY m.category
        ORDER BY total_reviews DESC
    """)
    
    # 总体指标
    summary = fetch_one("""
        SELECT 
            COUNT(DISTINCT m.meal_id) as total_dishes,
            ROUND(AVG(r.rating), 2) as overall_rating,
            COUNT(r.rating) as total_reviews,
            COUNT(DISTINCT r.user_id) as total_customers
        FROM meal_mapping m
        LEFT JOIN user_meal_rating r ON m.meal_id = r.meal_id
    """)
    
    return jsonify({
        "top_dishes": top_dishes or [],
        "rating_distribution": rating_dist or [],
        "category_stats": category_stats or [],
        "summary": summary or {}
    })

@app.route("/")
def root():
    if session.get("role"):
        return redirect(url_for("dashboard"))
    return redirect(url_for("login"))


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        role = request.form.get("role")
        if role == "customer":
            user_id = request.form.get("customer_user_id")
            user = resolve_user(user_id)
            if not user:
                flash("请选择有效的订餐人用户。")
                return redirect(url_for("login"))
            create_session("customer", user["user_name"], user["user_id"], user["user_name"])
            log_action("登录", "订餐人端", user["user_name"], "customer", user["user_id"])
            return redirect(url_for("customer_dashboard"))

        account = DEMO_ACCOUNTS.get(role)
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if not account or username != account["username"] or password != account["password"]:
            flash("账号或密码不正确。")
            return redirect(url_for("login"))
        create_session(role, account["display"])
        log_action("登录", f"{account['display']}", username, role)
        return redirect(url_for("dashboard"))

    return render_template("login.html", customer_users=get_customer_users())


@app.route("/register", methods=["POST"])
def register():
    user_name = request.form.get("user_name", "").strip()
    if not user_name:
        flash("注册用户名不能为空。")
        return redirect(url_for("login"))
    user_id = f"WEB{uuid.uuid4().hex[:12].upper()}"
    conn = get_db()
    try:
        with conn.cursor() as cursor:
            cursor.execute("INSERT INTO user_mapping (user_id, user_name) VALUES (%s, %s)", (user_id, user_name))
        conn.commit()
    finally:
        conn.close()
    create_session("customer", user_name, user_id, user_name)
    log_action("注册登录", "用户端", user_name, "customer", user_id)
    return redirect(url_for("customer_dashboard"))


@app.route("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


@app.route("/dashboard")
@login_required()
def dashboard():
    role = session.get("role")
    if role == "customer":
        return redirect(url_for("customer_dashboard"))
    if role == "merchant":
        return redirect(url_for("merchant_dashboard"))
    if role == "admin":
        return redirect(url_for("admin_dashboard"))
    return redirect(url_for("login"))


@app.route("/customer")
@login_required("customer")
def customer_dashboard():
    return render_template("customer.html", user=current_user())


@app.route("/profile")
@login_required("customer")
def profile():
    return render_template("profile.html", user=current_user())


@app.route("/merchant")
@login_required("merchant")
def merchant_dashboard():
    return render_template("merchant.html", user=current_user())


@app.route("/admin")
@login_required("admin")
def admin_dashboard():
    return render_template("admin.html", user=current_user())


@app.route("/recommendation")
def recommendation():
    if session.get("role") == "customer":
        return redirect(url_for("customer_dashboard"))
    return redirect(url_for("login"))


@app.route("/dishes")
def dishes():
    return render_template("dishes.html", user=current_user())


@app.route("/dish/<path:meal_name>")
def dish_detail(meal_name):
    return render_template("detail.html", user=current_user())


@app.route("/api/current_user")
def api_current_user():
    return jsonify(current_user())


@app.route("/api/users")
def api_users():
    return jsonify(get_customer_users())


@app.route("/api/stats")
def get_stats():
    row = fetch_one(
        """
        SELECT
            COUNT(*) AS total_records,
            COUNT(DISTINCT user_id) AS unique_users,
            COUNT(DISTINCT meal_id) AS unique_meals,
            ROUND(AVG(rating), 2) AS avg_rating
        FROM user_meal_rating
        """
    )
    return jsonify(
        {
            "total_records": row["total_records"],
            "unique_users": row["unique_users"],
            "unique_meals": row["unique_meals"],
            "avg_rating": normalize_score(row["avg_rating"]),
        }
    )


@app.route("/api/category_stats")
def category_stats():
    return jsonify(
        fetch_all(
            """
            SELECT category, COUNT(*) AS count, ROUND(AVG(rating), 2) AS avg_rating
            FROM user_meal_rating_with_names
            GROUP BY category
            ORDER BY count DESC
            """
        )
    )


@app.route("/api/top_dishes")
def top_dishes():
    return jsonify(
        fetch_all(
            """
            SELECT meal_name AS name, ROUND(AVG(rating), 2) AS avg_rating, COUNT(*) AS count
            FROM user_meal_rating_with_names
            GROUP BY meal_id, meal_name
            HAVING count >= 2
            ORDER BY avg_rating DESC, count DESC
            LIMIT 10
            """
        )
    )


@app.route("/api/word_cloud")
def word_cloud():
    rows = fetch_all(
        "SELECT review FROM user_meal_rating WHERE review IS NOT NULL AND review != '' LIMIT 5000"
    )
    words = []
    for row in rows:
        words.extend(jieba.cut(row["review"]))
    stop_words = {
        "的",
        "了",
        "在",
        "是",
        "我",
        "有",
        "和",
        "就",
        "不",
        "人",
        "都",
        "一个",
        "也",
        "很",
        "没有",
        "自己",
        "这个",
        "真的",
        " ",
        "\n",
    }
    filtered = [word for word in words if word.strip() and word not in stop_words and len(word) > 1]
    return jsonify([{"name": word, "value": count} for word, count in Counter(filtered).most_common(50)])


@app.route("/api/recommendations/<user_ref>")
def get_recommendations(user_ref):
    user = resolve_user(urllib.parse.unquote(user_ref))
    if not user:
        return jsonify({"user": None, "als": [], "popular": [], "item_based": [], "category_based": [], "long_tail": []})
    category_recs = get_category_recommendations(user["user_id"])
    item_recs = get_item_recommendations(user["user_id"])
    long_tail_recs = get_long_tail_recommendations(user["user_id"])
    action_summary = get_user_action_summary(user["user_id"])
    return jsonify(
        {
            "user": user,
            "als": get_als_recommendations(user["user_id"]),
            "popular": get_popular_recommendations(),
            "item_based": item_recs,
            "category_based": category_recs,
            "long_tail": long_tail_recs,
            "history": get_customer_history(user["user_id"]),
            "preferences": get_user_preferences(user["user_id"]),
            "action_summary": action_summary,
            "algorithm_flow": [
                {"name": "偏爱经典菜", "desc": "依据历史评分与协同过滤结果推荐稳定高满意度菜品"},
                {"name": "长尾新菜品", "desc": "排除已吃过菜品，优先挖掘评价人数较少但口碑达标的菜品"},
                {"name": "隐式反馈加权", "desc": f"浏览{action_summary.get('browse', 0)}、点赞{action_summary.get('like', 0)}、收藏{action_summary.get('favorite', 0)}参与权重"},
                {"name": "主动推荐排序", "desc": "按预测评分、相似度、偏好菜系、新鲜感权重综合排序"},
            ],
        }
    )


@app.route("/api/customer/recommendations")
@login_required("customer")
def customer_recommendations():
    return get_recommendations(session["user_id"])


@app.route("/api/customer/profile")
@login_required("customer")
def customer_profile():
    user_id = session["user_id"]
    return jsonify(
        {
            "user": current_user(),
            "preferences": get_user_preferences(user_id),
            "actions": get_user_action_summary(user_id),
            "history": get_customer_history(user_id, 20),
            "jwt": session.get("jwt"),
        }
    )


@app.route("/api/customer/preferences", methods=["POST"])
@login_required("customer")
def save_preferences():
    data = request.json or {}
    categories = data.get("categories") or []
    if isinstance(categories, str):
        categories = [item.strip() for item in categories.split(",") if item.strip()]
    min_rating = float(data.get("min_rating") or DEFAULT_PREFERENCES["min_rating"])
    scene = data.get("scene") or DEFAULT_PREFERENCES["scene"]
    execute(
        """
        REPLACE INTO web_user_preferences (user_id, categories, min_rating, scene, updated_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (
            session["user_id"],
            ",".join(categories),
            min_rating,
            scene,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    log_action("偏好设置", "用户端", f"{','.join(categories)} / {scene}")
    return jsonify({"success": True, "preferences": get_user_preferences(session["user_id"])})


@app.route("/api/customer/action", methods=["POST"])
@login_required("customer")
def customer_action():
    data = request.json or {}
    meal_name = data.get("meal_name", "")
    action_type = data.get("action_type", "browse")
    note = data.get("note", "")
    if action_type not in {"browse", "like", "favorite", "comment"}:
        return jsonify({"success": False, "error": "unsupported action"}), 400
    execute(
        """
        INSERT INTO web_user_actions (user_id, meal_name, action_type, note, created_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (session["user_id"], meal_name, action_type, note, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    log_action({"browse": "浏览统计", "like": "点赞", "favorite": "收藏", "comment": "评论"}[action_type], meal_name, note)
    return jsonify({"success": True, "summary": get_user_action_summary(session["user_id"])})


@app.route("/api/auth/verify")
def verify_token_api():
    token = request.headers.get("Authorization", "").replace("Bearer ", "") or session.get("jwt", "")
    payload = verify_jwt(token)
    return jsonify({"valid": bool(payload), "payload": payload})


@app.route("/api/all_dishes")
def all_dishes():
    return jsonify(
        fetch_all(
            """
            SELECT meal_name AS name, category, ROUND(AVG(rating), 2) AS avg_rating, COUNT(*) AS count
            FROM user_meal_rating_with_names
            GROUP BY meal_id, meal_name, category
            ORDER BY avg_rating DESC, count DESC
            LIMIT 300
            """
        )
    )


@app.route("/api/dish_info/<path:meal_name>")
def get_dish_info(meal_name):
    real_name = urllib.parse.unquote(meal_name)
    if session.get("role") == "customer":
        log_action("浏览统计", real_name, "查看详情")
        try:
            execute(
                """
                INSERT INTO web_user_actions (user_id, meal_name, action_type, note, created_at)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (session.get("user_id"), real_name, "browse", "详情页浏览", datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
            )
        except Exception:
            pass
    row = fetch_one(
        """
        SELECT
            meal_id,
            meal_name,
            category,
            ROUND(AVG(rating), 2) AS avg_rating,
            COUNT(*) AS count,
            GROUP_CONCAT(review SEPARATOR '|||') AS all_reviews
        FROM user_meal_rating_with_names
        WHERE meal_name = %s
        GROUP BY meal_id, meal_name, category
        """,
        (real_name,),
    )
    if not row:
        return jsonify({"error": "Not found"}), 404
    similar = fetch_all(
        """
        SELECT COALESCE(m.meal_name, i.similar_meal_id) AS meal_name,
               COALESCE(m.category, '未分类') AS category,
               ROUND(i.similarity, 3) AS similarity
        FROM item_recommendations i
        LEFT JOIN meal_mapping m ON i.similar_meal_id = m.meal_id
        WHERE i.meal_id = %s
        ORDER BY i.similarity DESC
        LIMIT 5
        """,
        (row["meal_id"],),
    )
    reviews = [item for item in (row["all_reviews"] or "").split("|||") if item and item.strip()]
    return jsonify(
        {
            "name": row["meal_name"],
            "category": row["category"],
            "avg_rating": normalize_score(row["avg_rating"]),
            "count": row["count"],
            "reviews": reviews[:8],
            "similar": similar,
        }
    )


@app.route("/api/submit_review", methods=["POST"])
def submit_review():
    data = request.json or {}
    user_name = data.get("user_name") or session.get("user_name")
    meal_name = data.get("meal_name")
    rating = int(data.get("rating", 0))
    review_text = data.get("review", "").strip()
    if not meal_name or rating < 1 or rating > 5 or not review_text:
        return jsonify({"success": False, "error": "评分、菜品和评论不能为空"}), 400

    user = fetch_one("SELECT user_id FROM user_mapping WHERE user_name = %s LIMIT 1", (user_name,))
    meal = fetch_one("SELECT meal_id FROM meal_mapping WHERE meal_name = %s LIMIT 1", (meal_name,))
    if not user or not meal:
        return jsonify({"success": False, "error": "用户或菜品不存在"}), 400

    conn = get_db()
    try:
        with conn.cursor() as cursor:
            cursor.execute(
                """
                INSERT INTO user_meal_rating (user_id, meal_id, rating, review_time, review)
                VALUES (%s, %s, %s, %s, %s)
                """,
                (user["user_id"], meal["meal_id"], rating, datetime.now().strftime("%Y-%m-%d %H:%M:%S"), review_text),
            )
        conn.commit()
    finally:
        conn.close()
    log_action("评论", meal_name, review_text, "customer", user["user_id"])
    try:
        execute(
            """
            INSERT INTO web_user_actions (user_id, meal_name, action_type, note, created_at)
            VALUES (%s, %s, %s, %s, %s)
            """,
            (user["user_id"], meal_name, "comment", review_text, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
        )
    except Exception:
        pass
    return jsonify({"success": True})


@app.route("/api/merchant/dashboard")
@login_required("merchant")
def merchant_api_dashboard():
    summary = fetch_one(
        """
        SELECT
            COUNT(DISTINCT meal_id) AS dish_count,
            COUNT(*) AS review_count,
            COUNT(DISTINCT user_id) AS customer_count,
            ROUND(AVG(rating), 2) AS avg_rating
        FROM user_meal_rating_with_names
        """
    )
    top = fetch_all(
        """
        SELECT meal_name, category, ROUND(AVG(rating), 2) AS avg_rating, COUNT(*) AS review_count
        FROM user_meal_rating_with_names
        GROUP BY meal_id, meal_name, category
        HAVING review_count >= 5
        ORDER BY avg_rating DESC, review_count DESC
        LIMIT 8
        """
    )
    low = fetch_all(
        """
        SELECT meal_name, category, ROUND(AVG(rating), 2) AS avg_rating, COUNT(*) AS review_count
        FROM user_meal_rating_with_names
        GROUP BY meal_id, meal_name, category
        HAVING review_count >= 5
        ORDER BY avg_rating ASC, review_count DESC
        LIMIT 8
        """
    )
    latest = fetch_all(
        """
        SELECT user_name, meal_name, category, rating, LEFT(COALESCE(review, ''), 90) AS review
        FROM user_meal_rating_with_names
        ORDER BY id DESC
        LIMIT 12
        """
    )
    return jsonify(
        {
            "summary": summary,
            "category_stats": fetch_all(
                """
                SELECT category, COUNT(*) AS review_count, ROUND(AVG(rating), 2) AS avg_rating
                FROM user_meal_rating_with_names
                GROUP BY category
                ORDER BY review_count DESC
                """
            ),
            "top_dishes": top,
            "low_dishes": low,
            "latest_reviews": latest,
            "behavior_logs": get_recent_logs(10),
        }
    )


@app.route("/api/merchant/reviews")
@login_required("merchant")
def merchant_reviews():
    page = max(int(request.args.get("page", 1) or 1), 1)
    page_size = min(max(int(request.args.get("page_size", 20) or 20), 10), 100)
    keyword = urllib.parse.unquote(request.args.get("q", "")).strip()
    category = urllib.parse.unquote(request.args.get("category", "")).strip()
    where = []
    params = []
    if keyword:
        where.append("(meal_name LIKE %s OR user_name LIKE %s OR review LIKE %s)")
        params.extend([f"%{keyword}%", f"%{keyword}%", f"%{keyword}%"])
    if category:
        where.append("category = %s")
        params.append(category)
    where_sql = "WHERE " + " AND ".join(where) if where else ""
    total = fetch_one(
        f"SELECT COUNT(*) AS value FROM user_meal_rating_with_names {where_sql}",
        params,
    )["value"]
    offset = (page - 1) * page_size
    rows = fetch_all(
        f"""
        SELECT id, user_name, meal_name, category, rating, review_time, LEFT(COALESCE(review, ''), 120) AS review
        FROM user_meal_rating_with_names
        {where_sql}
        ORDER BY id DESC
        LIMIT %s OFFSET %s
        """,
        params + [page_size, offset],
    )
    return jsonify(
        {
            "items": rows,
            "total": total,
            "page": page,
            "page_size": page_size,
            "pages": (total + page_size - 1) // page_size,
        }
    )


@app.route("/api/admin/categories")
@login_required("admin")
def admin_categories():
    return jsonify(
        fetch_all(
            """
            SELECT category, COUNT(DISTINCT meal_id) AS dish_count, COUNT(*) AS review_count, ROUND(AVG(rating), 2) AS avg_rating
            FROM user_meal_rating_with_names
            GROUP BY category
            ORDER BY dish_count DESC
            """
        )
    )


@app.route("/api/admin/dishes")
@login_required("admin")
def admin_dishes():
    keyword = urllib.parse.unquote(request.args.get("q", "")).strip()
    params = []
    where = ""
    if keyword:
        where = "WHERE v.meal_name LIKE %s OR v.category LIKE %s"
        params = [f"%{keyword}%", f"%{keyword}%"]
    rows = fetch_all(
        f"""
        SELECT
            v.meal_id,
            v.meal_name,
            COALESCE(o.category, v.category) AS category,
            ROUND(AVG(v.rating), 2) AS avg_rating,
            COUNT(*) AS review_count,
            COALESCE(o.cover_url, '') AS cover_url,
            COALESCE(o.status, '上架') AS status
        FROM user_meal_rating_with_names v
        LEFT JOIN web_dish_overrides o ON v.meal_name COLLATE utf8mb4_unicode_ci = o.meal_name COLLATE utf8mb4_unicode_ci
        {where}
        GROUP BY v.meal_id, v.meal_name, COALESCE(o.category, v.category), o.cover_url, o.status
        ORDER BY review_count DESC
        LIMIT 30
        """,
        params,
    )
    return jsonify(rows)


@app.route("/api/admin/dish", methods=["POST"])
@login_required("admin")
def admin_save_dish():
    data = request.json or {}
    meal_name = data.get("meal_name", "").strip()
    category = data.get("category", "").strip()
    status = data.get("status", "上架")
    cover_url = data.get("cover_url", "").strip()
    if not meal_name or not category:
        return jsonify({"success": False, "error": "菜品名称和分类不能为空"}), 400
    execute(
        """
        REPLACE INTO web_dish_overrides (meal_name, category, cover_url, status, updated_at)
        VALUES (%s, %s, %s, %s, %s)
        """,
        (meal_name, category, cover_url, status, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    log_action("美食条目 CRUD", meal_name, f"{category}/{status}")
    return jsonify({"success": True})


@app.route("/api/admin/dish/<path:meal_name>", methods=["DELETE"])
@login_required("admin")
def admin_delete_dish(meal_name):
    real_name = urllib.parse.unquote(meal_name)
    execute(
        """
        REPLACE INTO web_dish_overrides (meal_name, category, cover_url, status, updated_at)
        VALUES (
            %s,
            COALESCE((SELECT category FROM meal_mapping WHERE meal_name = %s LIMIT 1), '未分类'),
            '',
            '下架',
            %s
        )
        """,
        (real_name, real_name, datetime.now().strftime("%Y-%m-%d %H:%M:%S")),
    )
    log_action("美食条目 CRUD", real_name, "下架")
    return jsonify({"success": True})


@app.route("/api/admin/cover", methods=["POST"])
@login_required("admin")
def admin_cover_upload():
    data = request.json or {}
    meal_name = data.get("meal_name", "").strip()
    cover_url = data.get("cover_url", "").strip()
    if not meal_name or not cover_url:
        return jsonify({"success": False, "error": "菜品名称和封面地址不能为空"}), 400
    category_row = fetch_one("SELECT category FROM meal_mapping WHERE meal_name = %s LIMIT 1", (meal_name,))
    execute(
        """
        REPLACE INTO web_dish_overrides (meal_name, category, cover_url, status, updated_at)
        VALUES (%s, %s, %s, '上架', %s)
        """,
        (
            meal_name,
            category_row["category"] if category_row else "未分类",
            cover_url,
            datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        ),
    )
    log_action("封面上传", meal_name, cover_url)
    return jsonify({"success": True})


@app.route("/api/admin/dashboard")
@login_required("admin")
def admin_api_dashboard():
    counts = {
        "ratings": fetch_one("SELECT COUNT(*) AS value FROM user_meal_rating")["value"],
        "users": fetch_one("SELECT COUNT(*) AS value FROM user_mapping")["value"],
        "meals": fetch_one("SELECT COUNT(*) AS value FROM meal_mapping")["value"],
        "als_recommendations": fetch_one("SELECT COUNT(*) AS value FROM als_recommendations")["value"],
        "user_recommendations": fetch_one("SELECT COUNT(*) AS value FROM user_recommendations")["value"],
        "item_recommendations": fetch_one("SELECT COUNT(*) AS value FROM item_recommendations")["value"],
    }
    try:
        recommendation_metrics = fetch_all(
            """
            SELECT metric_name, ROUND(metric_value, 4) AS metric_value, detail, updated_at
            FROM recommendation_metrics
            ORDER BY metric_name
            """
        )
    except Exception:
        recommendation_metrics = []
    try:
        window_stats = fetch_all(
            """
            SELECT window_start, window_end, meal_id, review_count, ROUND(avg_rating, 2) AS avg_rating, user_count
            FROM streaming_window_stats
            ORDER BY window_start DESC, review_count DESC
            LIMIT 12
            """
        )
    except Exception:
        window_stats = []
    model_status = fetch_all(
        """
        SELECT recommend_type, COUNT(*) AS count, ROUND(AVG(predicted_rating), 2) AS avg_score, MAX(created_time) AS latest_time
        FROM als_recommendations
        GROUP BY recommend_type
        ORDER BY recommend_type
        """
    )
    return jsonify(
        {
            "counts": counts,
            "model_status": model_status,
            "framework": "Python Flask",
            "deploy_mode": "Linux + Docker",
            "database": MYSQL_CONFIG["database"],
            "host": MYSQL_CONFIG["host"],
            "port": 5001,
            "recommendation_metrics": recommendation_metrics,
            "window_stats": window_stats,
            "category_stats": fetch_all(
                """
                SELECT category, COUNT(*) AS review_count, ROUND(AVG(rating), 2) AS avg_rating
                FROM user_meal_rating_with_names
                GROUP BY category
                ORDER BY review_count DESC
                """
            ),
            "behavior_logs": get_recent_logs(20),
        }
    )


if __name__ == "__main__":
    init_web_tables()
    print("SK3010 meal recommendation web is running at http://0.0.0.0:5001")
    app.run(host="0.0.0.0", port=5001, debug=False)

import json
import os
from flask import request

def get_user_recommendations(user_id, limit=10):
    """加载用户推荐列表"""
    rec_path = '/opt/data/recommendations.json'
    if not os.path.exists(rec_path):
        return []
    for filename in os.listdir(rec_path):
        if filename.startswith('part-'):
            filepath = os.path.join(rec_path, filename)
            recs = []
            with open(filepath, 'r', encoding='utf-8') as f:
                for line in f:
                    data = json.loads(line.strip())
                    if data.get('UserID') == user_id:
                        recs.append({
                            'MealID': data['MealID'],
                            'score': data.get('like_count', 0)
                        })
                        if len(recs) >= limit:
                            break
            return recs
    return []

@app.route('/recommend')
def recommendation():
    user_id = request.args.get('user_id', 'A0705654XT5UCAYOY7TH')
    dining_scene = request.args.get('scene', '')  # 早餐/午餐/晚餐
    cuisine = request.args.get('cuisine', '')      # 菜系
    min_rating = request.args.get('min_rating', 3) # 最低评分

    # 加载基础推荐
    recs = get_user_recommendations(user_id)

    # TODO: 根据偏好过滤推荐
    # 如果你有菜品详细信息，可以这样过滤：
    # if dining_scene:
    #     recs = [r for r in recs if r.get('scene') == dining_scene]

    return render_template('recommendation.html',
                         recommendations=recs,
                         user_id=user_id,
                         current_scene=dining_scene,
                         current_cuisine=cuisine,
                         current_min_rating=min_rating)

# ================= 商家端 =================
@app.route('/merchant')
def merchant_page():
    meal_id = request.args.get('meal_id', '')
    if not meal_id:
        return "请输入菜品ID，例如 /merchant?meal_id=B000H00VBQ", 400
    
    # 读取商家数据
    stats = {}
    try:
        import os
        for f in os.listdir('/opt/data/meal_stats.json'):
            if f.startswith('part-'):
                with open(f'/opt/data/meal_stats.json/{f}', 'r') as file:
                    for line in file:
                        data = json.loads(line)
                        if data.get('MealID') == meal_id:
                            stats = data
                            break
    except:
        pass
    
    if not stats:
        return f"未找到菜品 {meal_id} 的数据", 404
        
    return render_template('merchant.html', stats=stats, meal_id=meal_id)

# ================= 管理端 =================
@app.route('/admin')
def admin_page():
    # 读取管理员数据
    admin_stats = {}
    try:
        with open('/opt/data/admin_stats.json', 'r') as f:
            admin_stats = json.load(f)
    except Exception as e:
        return f"读取数据失败: {e}", 500
        
    return render_template('admin.html', stats=admin_stats)



