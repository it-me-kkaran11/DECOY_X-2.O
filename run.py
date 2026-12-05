from app import create_app, socketio
app = create_app()
if __name__ == "__main__":
    print("DECOY-X dashboard: http://127.0.0.1:5000")
    socketio.run(app, host="127.0.0.1", port=5000, allow_unsafe_werkzeug=True)
