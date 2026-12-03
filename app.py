
import os
from flask import Flask, render_template, abort, redirect, flash, request, session, url_for
import db
import sqlite3
import secrets


# Added Secure Branch
from werkzeug.security import generate_password_hash, check_password_hash
from functools import wraps 
# Reference for form handeling using flash:
# https://flask.palletsprojects.com/en/stable/patterns/flashing/

app = Flask(__name__)
app.secret_key = os.environ.get("SECRET_KEY", "dev_only_change_me")
app.teardown_appcontext(db.close_db)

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
        flash("Account Created. You can now log in")
        return redirect(url_for("login"))

    return render_template("register.html")

# Routing for login
@app.route("/login", methods =["GET", "POST"])
def login():
    if request.method == "POST": # if the request is POST
        # get the username and password from the form
        username = request.form.get("username", "")
        password = request.form.get("password", "")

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
            flash("Logged in.")
            return redirect(url_for("board"))

        flash("Wrong username or password.")
    return render_template("login.html")

# Routing logout for users 
@app.route("/logout")
def logout():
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
                           api_key_display="****" + user["api_key"][-4])

# Routing to admin
@app.route("/admin")
@admin_required # decorator to verify admin role
def admin():
    users = db.get_db().execute( # connect to db
       "SELECT id, username, email, is_admin from users"
        ).fetchall() # fetch all from sql query
    return render_template("admin.html", users=users, log_lines=[]) # log_lines is initialized as empty 


# Debug route removed totally to help hide sensitive info

if __name__ == "__main__":
    if not os.path.exists(db.DB_PATH):
        db.init_db()
    app.run(host="127.0.0.1", port=5000, debug=False) # removed debug totally