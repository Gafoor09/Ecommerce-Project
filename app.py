from flask import Flask,request,flash,redirect,url_for,render_template,jsonify,session,make_response
from  otp import genotp
from flask_session import Session
from stoken import endata,dndata
from cmail import send_mail
from flask_bcrypt import Bcrypt
from werkzeug.utils import secure_filename
import os
from mysql.connector import (connection)
mydb=connection.MySQLConnection(user='root',host='localhost',password='Gafoor',database='ecom2456db')
app=Flask(__name__)
BASE_URL=os.path.abspath(os.path.dirname(__file__))
print(BASE_URL)
UPLOAD_FOLDER=os.path.join(BASE_URL,'static','uploads')
ALLOWED_EXTENSIONS={'png','jpg','jpeg','webp','gif'}
MAX_CONTENT_LENGTH=6*1024*1024
os.makedirs(UPLOAD_FOLDER,exist_ok=True)
app.config['SESSION_TYPE'] = 'filesystem'
app.config['UPLOAD_FOLDER']=UPLOAD_FOLDER
app.config['MAX_CONTENT_LENGTH']=MAX_CONTENT_LENGTH
Session(app)
bcrypt=Bcrypt(app)
app.secret_key='code9090'
@app.route('/')
def index():
    return render_template('welcome.html')
@app.route('/home')
def home():
    return render_template('index.html')
@app.route('/admincreate',methods=['GET','POST'])
def admincreate():
    if request.method=='POST':
        admin_username=request.form['username']
        admin_email=request.form['email']
        admin_password=request.form['password']
        admin_address=request.form['address']
        admin_agree=request.form['agree']
        gotp=genotp() #generates dynamic otp
        admin_data={'admin_username':admin_username,'admin_email':admin_email,'admin_password':admin_password,'admin_address':admin_address,'admin_agree':admin_agree,'admin_otp':gotp}
        subject=f"Admin OTP verify"
        body=f"Use the OTP :{gotp}"
        send_mail(to=admin_email,subject=subject,body=body)
        flash('otp has been sent to given mail')
        return redirect(url_for('adminotpverify',serverdata=endata(admin_data)))
    return render_template('admincreate.html')
@app.route('/adminotpverify/<serverdata>',methods=['GET','POST'])
def adminotpverify(serverdata):
    if request.method=='POST':
        adminotp=request.form['otp']
        try:
            d_data=dndata(serverdata)
        except Exception as e:
            print(e)
            flash('could not verify details')
            return redirect(url_for('admincreate'))
        if adminotp==d_data['admin_otp']:
            hash_password=bcrypt.generate_password_hash(d_data['admin_password'])
            print(hash_password)
            try:
                cursor=mydb.cursor(buffered=True)
                cursor.execute('insert into admindata(adminid,admin_username,admin_useremail,admin_password,admin_address,admin_agree) values(uuid_to_bin(uuid()),%s,%s,%s,%s,%s)',[d_data['admin_username'],d_data['admin_email'],hash_password,d_data['admin_address'],d_data['admin_agree']])
                mydb.commit()
                cursor.close()
            except Exception as e:
                print(e)
                flash('Could not store details')
                return redirect(url_for('adminotpverify',serverdata=serverdata))
            else:
                flash('admin registration successfull')
                return redirect(url_for('adminlogin'))
        else:
            flash('OTP was wrong')
            return redirect(url_for('adminotpverify',serverdata=serverdata))
    return render_template('adminotp.html')
@app.route('/adminlogin',methods=['GET','POST'])
def adminlogin():
    if request.method=='POST':
        login_email=request.form['email']
        login_password=request.form['password']
        try:
            cursor=mydb.cursor(buffered=True)
            cursor.execute('select count(admin_useremail) from admindata where admin_useremail=%s',[login_email])
            count_email=cursor.fetchone()
            if count_email:
                if count_email[0]==1:
                    cursor.execute('select admin_password from admindata where admin_useremail=%s',[login_email])
                    stored_password=cursor.fetchone()
                    if bcrypt.check_password_hash(stored_password[0],login_password):
                        session['admin']=login_email
                        return redirect(url_for('admindashboard'))
                    else:
                        flash('password is wrong')
                        return redirect(url_for('adminlogin'))
                elif count_email[0]==0:
                    flash('email not found')
                    return redirect(url_for('adminlogin'))
            else:
                flash('could not verfiy email')
                return redirect(url_for('adminlogin'))
        except Exception as e:
            print(e)
            flash('could not verify adminlogin')
            return redirect(url_for('adminlogin'))
    return render_template('adminlogin.html')
@app.route('/admindashboard')
def admindashboard():
    if not session.get('admin'):
        flash('login to access dashboard')
        return redirect(url_for('adminlogin'))
    return render_template('adminpanel.html')
def allowed_file(filename:str)->bool:
    return '.' in filename and filename.rsplit('.',1)[1].lower() in ALLOWED_EXTENSIONS
@app.route('/additem',methods=['GET','POST'])
def additem():
    if not session.get('admin'):
        flash('login to access this page')
        return redirect(url_for('adminlogin'))
    if request.method=='POST':
        item_name = request.form['title']
        item_description = request.form['Description']
        item_about = request.form['About_item']
        item_quantity = request.form['quantity']
        item_price = request.form['price']
        item_category = request.form['category']
        item_imagedata = request.files['file']
        imagename=item_imagedata.filename
        if item_imagedata and imagename:
            if not allowed_file(imagename):
                flash('File type not allowed.Plz give png,jpg,jpeg,webp,gif')
                return redirect(url_for('additem'))
            orig_secure = secure_filename(imagename)
            ext = os.path.splitext(orig_secure)[1]
            filename = str(genotp()) + ext
            save_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            try:
                item_imagedata.save(save_path)
            except Exception as e:
                print(e)
                flash('could not save file')
                return redirect(url_for('additem'))
            #db connection 
            try:
                cursor = mydb.cursor(buffered=True)
                cursor.execute('select bin_to_uuid(adminid) from admindata where admin_useremail=%s',[session['admin']])
                added_by = cursor.fetchone()
                if added_by:
                    cursor.execute('''insert into items(itemid,item_name,item_description,item_about,item_quantity,item_price,item_category,item_filename,added_by)values(uuid_to_bin(uuid()),%s,%s,%s,%s,%s,%s,%s,uuid_to_bin(%s))''',[item_name,item_description,item_about,item_quantity,item_price,item_category,filename,added_by[0]])
                    mydb.commit()
                    cursor.close()
            except Exception as e:
                print(e)
                flash('could not add item to database')
                if save_path:
                    os.remove(save_path)
                return redirect(url_for('additem'))
            else:
                flash('Item added successfully')
    return render_template('additem.html')
app.run(use_reloader=True,debug=True)