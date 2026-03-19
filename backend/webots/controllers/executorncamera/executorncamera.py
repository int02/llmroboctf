import os
import json
import cv2
import numpy as np
from controller import Robot
from multiprocessing import shared_memory

# ================================
# SETTINGS
# ================================
CAMERA_NAME = "camera"
TIME_STEP = 32
ACTIONS_FILE = "latest_actions.json"

WIDTH = 512
HEIGHT = 512
CHANNELS = 3

FRAME_BYTES = WIDTH * HEIGHT * CHANNELS
HEADER_BYTES = 4
TOTAL_BYTES = FRAME_BYTES + HEADER_BYTES

SPEED = 6.0  # Wheel velocity (rad/s)

# Gripper positions
GRIPPER_OPEN = 0.0
GRIPPER_CLOSED = 0.8

# ================================
# AUTONOMOUS PERCEPTION & ACTION
# ================================
def autonomous_step(frame_np):
    """
    Very simple perception: check for obstacles in front
    Returns a high-level action string
    """
    # Convert image to grayscale (simple obstacle detection)
    gray = cv2.cvtColor(frame_np, cv2.COLOR_BGR2GRAY)

    # Threshold to detect "bright obstacles" (just an example)
    thresh = cv2.threshold(gray, 200, 255, cv2.THRESH_BINARY)[1]

    # Split left/right regions
    left_region = thresh[:, :thresh.shape[1]//2]
    right_region = thresh[:, thresh.shape[1]//2:]

    # Count white pixels (obstacles)
    left_count = np.sum(left_region > 0)
    right_count = np.sum(right_region > 0)

    # Decision logic
    if left_count < 500 and right_count < 500:
        return "move_forward"
    elif left_count > right_count:
        return "turn_right"
    else:
        return "turn_left"

# ================================
# INITIALIZE ROBOT
# ================================
robot = Robot()

# Camera
camera = robot.getDevice(CAMERA_NAME)
if camera is None:
    raise RuntimeError(f"Camera '{CAMERA_NAME}' not found on robot")
camera.enable(TIME_STEP)

# ================================
# WHEELS
# ================================
front_left = robot.getDevice("front left wheel")
back_left = robot.getDevice("back left wheel")
front_right = robot.getDevice("front right wheel")
back_right = robot.getDevice("back right wheel")

motors = [front_left, back_left, front_right, back_right]
for m in motors:
    m.setPosition(float("inf"))
    m.setVelocity(0.0)

# ================================
# GRIPPER
# ================================

try:
    left_finger = robot.getDevice("fingerjoint::left finger joint")
    right_finger = robot.getDevice("fingerjoint::right finger joint")

    left_finger.setVelocity(1.0)
    right_finger.setVelocity(1.0)

    print("Gripper initialized")
except:
    left_finger = None
    right_finger = None
    print("Warning: Gripper motors not found")

# ================================
# SHARED MEMORY CAMERA
# ================================
shm = shared_memory.SharedMemory(create=True, size=TOTAL_BYTES, name="webots_cam")
frame_id = np.ndarray((1,), dtype=np.int32, buffer=shm.buf[:4])
frame_buf = np.ndarray((HEIGHT, WIDTH, CHANNELS), dtype=np.uint8, buffer=shm.buf[4:])
print("Webots shared memory camera initialized: webots_cam")

# ================================
# MOTOR ACTIONS
# ================================
def apply_action(name):

    # --- movement ---
    if name == "move_forward":
        left = SPEED
        right = SPEED

    elif name == "move_backward":
        left = -SPEED
        right = -SPEED

    elif name == "turn_left":
        left = -SPEED
        right = SPEED

    elif name == "turn_right":
        left = SPEED
        right = -SPEED

    # --- gripper ---
    elif name == "grab_object" and left_finger and right_finger:
        print("[Executor] Closing gripper")
        left_finger.setPosition(GRIPPER_CLOSED)
        right_finger.setPosition(GRIPPER_CLOSED)
        return

    elif name == "release_object" and left_finger and right_finger:
        print("[Executor] Opening gripper")
        left_finger.setPosition(GRIPPER_OPEN)
        right_finger.setPosition(GRIPPER_OPEN)
        return

    else:
        left = 0
        right = 0

    front_left.setVelocity(left)
    back_left.setVelocity(left)
    front_right.setVelocity(right)
    back_right.setVelocity(right)

# ================================
# ACTION EXECUTOR STATE
# ================================
current_action = None
action_end_time = 0

# ================================
# MAIN LOOP
# ================================
counter = 0

while robot.step(TIME_STEP) != -1:

    # ------------------------
    # CAMERA STREAM
    # ------------------------
    img = camera.getImageArray()
    if img is not None:
        img_np = np.array(img, dtype=np.uint8)

        if img_np.shape[0] == WIDTH:
            img_np = np.transpose(img_np, (1, 0, 2))

        if img_np.shape[2] == 4:
            img_np = img_np[:, :, :3]

        img_np = img_np[:, :, ::-1]
        img_np = np.rot90(img_np, k=-1)

        frame_buf[:] = img_np
        counter += 1
        frame_id[0] = counter

    # ------------------------
    # READ ACTION FILE
    # ------------------------
    if os.path.exists(ACTIONS_FILE) and current_action is None:
        try:
            with open(ACTIONS_FILE, "r") as f:
                actions = json.load(f)

            if isinstance(actions, list) and len(actions) > 0:

                action = actions.pop(0)

                if "action" in action and "duration" in action:
                    name = action["action"]
                    duration = float(action.get("duration", 1.0))
                else:
                    name = list(action.keys())[0]
                    duration = float(action[name])

                current_action = name
                action_end_time = robot.getTime() + duration

                print(f"[Executor] Starting action: {current_action} for {duration}s")

                with open(ACTIONS_FILE, "w") as f:
                    json.dump(actions, f)

            else:
                print("[Executor] No actions found:", actions)

        except Exception as e:
            print("[Executor] Error reading actions:", e)

    # ------------------------
    # APPLY CURRENT ACTION
    # ------------------------
    if current_action is None:
        apply_action("stop")
        continue

    apply_action(current_action)

    # Stop after short step
    if robot.getTime() >= action_end_time:
        apply_action("stop")
        print(f"[Autonomous] Completed action: {current_action}")
        current_action = None