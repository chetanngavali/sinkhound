import os
import pickle
import yaml
import subprocess

def handle(request):
    user_id = request.args.get("id")
    cursor.execute(f"SELECT * FROM accounts WHERE id = {user_id}")
    data = pickle.loads(request.data)
    cfg = yaml.load(request.form["config"])
    subprocess.run(f"echo {user_id}", shell=True)
    return data, cfg
