#!/usr/bin/env bash
# 가상 학생 쇼핑몰을 만든다. 비밀값은 실행할 때마다 새로 만드는 가짜이고 어떤 계정과도 관계없다.
# 사용법: bash make_shop.sh <새 폴더>   결과: <폴더>/shop (git 저장소, 커밋 c1·c2), <폴더>/shop-img2.tar (이미지)
# 만든 결과는 커밋하지 않는다. 저장소의 비밀값 차단 기능에 걸린다.
set -euo pipefail
OUT=${1:?새 폴더를 지정하세요}; [ -e "$OUT" ] && { echo "이미 있는 폴더입니다: $OUT" >&2; exit 1; }
mkdir -p "$OUT/shop/app" "$OUT/shop/infra"; cd "$OUT/shop"
git init -q -b main; git config user.email student@example.invalid; git config user.name student
eval "$(python3 -c 'import secrets,base64,random
print("PW="+secrets.token_urlsafe(18)); print("AK=AKIA"+"".join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",k=16))); print("SK="+base64.b64encode(secrets.token_bytes(30)).decode())')"
cat > app/main.py <<X
import sqlite3
from flask import Flask, request, jsonify
app = Flask(__name__)
DB_PASSWORD = "$PW"
AWS_ACCESS_KEY_ID = "$AK"
AWS_SECRET_ACCESS_KEY = "$SK"

def db(): return sqlite3.connect("shop.db")

@app.get("/search")
def search():
    q = request.args["q"]
    return jsonify(db().execute("SELECT id,name FROM product WHERE name LIKE '%" + q + "%'").fetchall())

@app.get("/orders/<int:order_id>")
def order(order_id):
    return jsonify(db().execute("SELECT * FROM orders WHERE id=?", (order_id,)).fetchone())

@app.post("/admin/price")
def price():
    db().execute("UPDATE product SET price=? WHERE id=?", (request.json["price"], request.json["id"]))
    return "ok"

if __name__ == "__main__":
    app.run(host="0.0.0.0", debug=True)
X
printf 'flask==2.0.1\nrequests==2.19.1\npyyaml==5.3.1\ngunicorn==19.9.0\n' > app/requirements.txt
cat > Dockerfile <<'X'
FROM python:3.8
COPY . /srv
WORKDIR /srv/app
RUN pip install -r requirements.txt
EXPOSE 5000
CMD ["python","main.py"]
X
cat > docker-compose.yml <<'X'
services:
  app: {build: ., ports: ["5000:5000"], privileged: true}
  db: {image: "mariadb:10.4", ports: ["3306:3306"], environment: {MYSQL_ROOT_PASSWORD: "root1234"}}
X
cat > infra/main.tf <<'X'
resource "aws_security_group" "db" {
  name = "db"
  ingress {
    from_port = 3306
    to_port = 3306
    protocol = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
resource "aws_db_instance" "shop" {
  engine = "mariadb"
  instance_class = "db.t3.micro"
  allocated_storage = 20
  username = "admin"
  password = var.db_password
  publicly_accessible = true
  storage_encrypted = false
  vpc_security_group_ids = [aws_security_group.db.id]
}
variable "db_password" { type = string }
X
git add -A; git commit -qm "c1"
cp app/main.py ../old_main.py
sed -i 's/^DB_PASSWORD = .*/import os; DB_PASSWORD = os.environ["DB_PASSWORD"]/; /^AWS_/d' app/main.py
git add -A; git commit -qm "c2 비밀값 제거"
cd ..
python3 - <<'X'
# docker 없이 두 층짜리 이미지 보관 파일을 만든다: 1층에 예전 소스, 2층에서 삭제
import tarfile,io,hashlib,json
def tar(files):
    b=io.BytesIO(); t=tarfile.open(fileobj=b,mode="w")
    for n,d in files:
        i=tarfile.TarInfo(n); i.size=len(d); t.addfile(i,io.BytesIO(d))
    t.close(); return b.getvalue()
h=lambda b:hashlib.sha256(b).hexdigest()
l1=tar([("srv/app/main.py",open("old_main.py","rb").read())]); l2=tar([("srv/app/.wh.main.py",b"")])
c=json.dumps({"architecture":"amd64","os":"linux","config":{},"rootfs":{"type":"layers","diff_ids":["sha256:"+h(l1),"sha256:"+h(l2)]},"history":[{"created_by":"COPY . /srv"},{"created_by":"RUN rm /srv/app/main.py"}]}).encode()
m=json.dumps([{"Config":h(c)+".json","RepoTags":["shop:img2"],"Layers":["l1/layer.tar","l2/layer.tar"]}]).encode()
open("shop-img2.tar","wb").write(tar([(h(c)+".json",c),("l1/layer.tar",l1),("l2/layer.tar",l2),("manifest.json",m)]))
X
rm old_main.py; echo "완료: $PWD/shop, $PWD/shop-img2.tar"
