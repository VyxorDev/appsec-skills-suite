from flask import render_template

def greet(name):
    return render_template("greet.html", name=name)
