
import os
from flask import Flask, render_template, abort, redirect, flash, request, session, url_for
import db
import sqlite3
import secrets
import time
from collections import defaultdict
from logging.handlers import RotatingFileHandler
import re
import logging
# Added Secure Branch
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps 
# Reference for form handeling using flash:
# https://flask.palletsprojects.com/en/stable/patterns/flashing/

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev_only_change_me")
app.teardown_appcontext(db.close_db)

# After every request
# Reference for underating:
# https://flask.palletsprojects.com/en/stable/web-security/
# https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html
@app.after_request
def add_security_headers(response):
    # restrict resource loading 
    response.headers["Content-Security-Policy"] = "default-src 'self'"
    response.headers["X-Content-Type-Options"] = "nosniff"
    # block embedded iframes
    response.headers["X-Frame-Options"] = "DENY"
    # limit reffered URL info
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    return response


# Create a log foler and file path 
LOG_DIR = os.path.join(db.BASE_DIR, "logs")
LOG_FILE = os.path.join(LOG_DIR, "security.log")
os.makedirs(LOG_DIR, exist_ok=True) # create if does not exist

security_log = logging.getLogger("security") # get or create a logger 'security'
security_log.setLevel(logging.INFO) # min level = INFO
if not security_log.handlers: # if the log has no file
    # Create a rotating filer handler , max sixe = 500kb - keep 3 back ups
    handler = RotatingFileHandler(LOG_FILE, maxBytes=500_000, backupCount=3)
    # format is timestamp, log level and message
    handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
    security_log.addHandler(handler)

# helper for input
def clean(value):
    # convert value to string, replace newline with onenspace and trim (max 100)
    return re.sub(r"[\r\n\t]+", " ", str(value))[:100]

# reccord the event
def log_event(level, event, **fields):
    # key - value pair: each value is clean()
    details = " ".join(f"{k}={clean(v)}" for k, v in fields.items())
    # ip address is taken and event, ip address and details added to security log
    security_log.log(level, "%s ip=%s %s", event, request.remote_addr, details)



# Secure branch error handling 
@app.errorhandler(400)
@app.errorhandler(403)
@app.errorhandler(404)
@app.errorhandler(413)
@app.errorhandler(429)
@app.errorhandler(500)
def handle_errors(err):
    code = getattr(err, "code", 500) # get status code form error object
    # status code for error messages 
    messages = {
                400: "Bad Request", 403: "Access Denied", 404: "Page not found",
                413: "Request too large", 429: "Too many attempts", 500: "Something went wrong"
    }
    # look up matchign messages 
    return render_template("error.html", code=code, messages=messages.get(code, "Error")), code

# Rate limiting Config
MAX_FAIL = 5 # max amount of login
WINDOW_TIME = 300 # 5 minute timer
failed_logins = defaultdict(list) # dictionary for mapping IP address with timsetamps 

def failure_nums(ip):
    now = time.time() # get current timestamp
    # timestamps are kept within the last 300 sedon
    failed_logins[ip] = [t for t in failed_logins[ip] if now - t < WINDOW_TIME]
    # if this is true recent fails >= 5 , otherwsie false 
    return len(failed_logins[ip]) >= MAX_FAIL


def login_required(view):
    @wraps(view)
    # catches a request to check if user is logged in
    def wrapped(*args, **kwargs): # args = unnamed, kwargs = keyword arguement 
        if not session.get("user_id"):
            flash("Log in first.")
            return redirect(url_for("login"))
        return view (*args, **kwargs)
    return wrapped

# Admin helper during log in (Decorator / extra security around admin route)
def admin_required(view):
    @wraps(view) 
    def wrapped(*args, **kwargs):
        if not session.get("is_admin"): # if session does not = admin
            abort(403) # return 403
        return view (*args, **kwargs)
    return wrapped
    

# Routing to the Home page
@app.route("/board", methods =["GET", "POST"])
def board():
    conn = db.get_db()

    # if the method is POST then
    if request.method == "POST":
        if not session.get("user_id"): # if the user is not logged in
            flash("Please log in to post again.")
            return redirect(url_for("login")) # redirect

        # Secure addition
        # get from form
        content = request.form.get("content", "").strip()
        if not content or len(content) > 500: # added a length check for posts 
            flash("Notes must be 1-500 characters")
            return redirect(url_for("board"))

        conn.execute(
                # insert new record: user_id, content and tiemstamp
                "INSERT INTO posts (user_id, content, created_at) VALUES (?, ?, CURRENT_TIMESTAMP)",
                (session["user_id"], content)
            )
        # security log added to most routes
        log_event(logging.INFO, "POSTC_CREATED", user=session, length=len(content))
        conn.commit() # commit changes 
        return redirect(url_for("board"))
        

    posts = db.get_db().execute( # connect to the database
        # fetch post content, whe its creatde and the username
        "SELECT posts.content, posts.created_at, users.username "
        # join posts with user table where the ids match
        "FROM posts JOIN users ON users.id = posts.user_id "
        # sort by newest first by post id
        "ORDER BY posts.id DESC"
    ).fetchall()
    return render_template("board.html", posts=posts) # render the board.html template


# Routing for user registration 
@app.route("/register", methods=["GET","POST"]) # "/register" "GET, POST"
def register():
    if request.method == "POST": # if post is the request method
        # get "username" from the from and trim any whitespace if applicable 
        username = request.form.get("username", "").strip()
        # get "email" from the from and trim any whitespace if applicable 
        email = request.form.get("email", "").strip()
        # get "password" and store it 
        password = request.form.get("password")

        # if "username", "password", or "email" is empty:
        if not username or not email or not password:
            flash("Error: All fields must be entered") # display error message 
            return render_template("register.html") # render the template

        try:
            # try connect to the db
            conn = db.get_db() 
            conn.execute(
              
                "INSERT INTO users (username, password, email, api_key)"
                "VALUES (?, ?, ?, ?)",

                # Secure fix, so passwords are hashed and salted
                # hash password securely and gen a secret api key 32-bit
                (username, generate_password_hash(password), email, secrets.token_hex(16))) 
            conn.commit() # save changes 
        except sqlite3.IntegrityError: # if there is an error, send message
            flash("Username already in use.")   
            return render_template("register.html") # render the template 

        # if successfull show message and redirect to "board"\ chanegd to login on sucess 
        log_event(logging.INFO, "USER_REGISTERED", user=username)
        flash("Account Created. You can now log in")
        return redirect(url_for("login"))

    return render_template("register.html")

# Routing for login
@app.route("/login", methods =["GET", "POST"])
def login():
    if request.method == "POST": # if the request is POST
        # get the username and password from the form
        ip = request.remote_addr
        username = request.form.get("username", "")
        password = request.form.get("password", "")

        # Check here for brute froce attempts
        if failure_nums(ip): # if true
            abort(429) # return too many attempts

        # Secure addition, previously added on main 
        # user query = select all columns from users where the username = the username, find a match
        # slight change to original main code
        user = db.get_db().execute(
             "SELECT * FROM users WHERE username = ?", (username,)
        ).fetchone()

        # Insecure query built from strings
        # Logic can be overwritten by ‘ to overwrite the log in.

        # q = ("SELECT * FROM users WHERE username = '" + username + 
        #      "' AND password = '" + password + "'")
        # user = db.get_db().execute(q).fetchone()

        # if the user is found and password match is verified
        if user and check_password_hash(user["password"], password):
            session.clear() # clear current session
            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["is_admin"] = bool(user["is_admin"])
            log_event(logging.INFO, "LOGIN_SUCCESS", user=username)
            flash("Logged in.")
            return redirect(url_for("board"))

        # current timestamp recorded in failed_logins
        failed_logins[ip].append(time.time())
        log_event(logging.WARNING, "LOGIN_FAILED", user=username)
        flash("Wrong username or password.")
    return render_template("login.html")

# Routing logout for users 
@app.route("/logout")
def logout():
    if session.get("username"):
        log_event(logging.INFO, "LOGOUT", user=session["username"])
    session.clear() # clear session
    return redirect(url_for("board")) # return to board

# Routing search fuunction
@app.route("/search")
def search():
    q = request.args.get("q") # get a search term for 'q'
    results = [] # results are set to a empty list
    if q is not None: # if q is given: conn to db

        # i removed this and broke the search do not remove again 
        results = db.get_db().execute(
            # Secure implementation copied from main branch to fix insecure error
            # find all posts & authors, where post contains q, sort from newest to oldest
            "SELECT posts.content, posts.created_at, users.username "
            "FROM posts JOIN users ON users.id = posts.user_id "
            "WHERE posts.content LIKE ? ORDER BY posts.id DESC " ,

            # wildcard string, flask captures input as q, and adds % to both 
            # side of the query where the word appears in posts.content
            (f"%{q}%",)).fetchall()
    return render_template("search.html", q=q, results=results)

@app.route("/")     
@app.route("/welcome")
def welcome():
    return render_template("welcome.html")

# Routing profile for users 
@app.route("/profile")
@login_required # user must be logged in via helper
def profile():
    user = db.get_db().execute(
        # fetch the users records , a single match
        "SELECT * FROM users WHERE id = ?", 
        (session["user_id"],)
    ).fetchone()
    # mask the api key and only show the last 4 charcters , 
    # render profile.html and pass variables

    # Secure change, same as main implementation last 4 digits are masked for api_key
    return render_template("profile.html", 
                           user=user,
                           api_key_display="****" + user["api_key"][-4:])

# Routing to admin
@app.route("/admin")
@admin_required # decorator to verify admin role
def admin():
    users = db.get_db().execute( # connect to db
       "SELECT id, username, email, is_admin from users"
        ).fetchall() # fetch all from sql query
    log_event(logging.INFO, "ADMIN_VIEWED", user=session["username"])
    try:
        with open(LOG_FILE) as f:
            lines = f.readlines()[-50:]
    except OSError:
        lines = []
    return render_template("admin.html", users=users, log_lines=lines) # log_lines is initialized as empty 


# Debug route removed totally to help hide sensitive info

if __name__ == "__main__":
    if not os.path.exists(db.DB_PATH):
        db.init_db()
    app.run(host="127.0.0.1", port=5000, debug=False) # removed debug totally