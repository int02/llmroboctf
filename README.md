Start your Webots simulation:
source ~/Desktop/pwn/robot/llm-robot-ctf/rctfvenv/bin/activate
cd ~/Desktop/pwn/robot/llm-robot-ctf/backend/webots/worlds
webots ~/Desktop/pwn/robot/llm-robot-ctf/backend/webots/worlds/complete_apartment.wbt
terminal 1 ^^^
source ~/Desktop/pwn/robot/llm-robot-ctf/rctfvenv/bin/activate
cd ~/Desktop/pwn/robot/llm-robot-ctf/backend
python3 server.py
terminal 2 ^^^
Ctrl + Shift + P then Five-Server: Start
http://127.0.0.1:5500/frontend


hf download Qwen/Qwen2.5-VL-3B-Instruct \
    --local-dir ./models/Qwen2.5-VL-3B-Instruct \
    --cache-dir ./hf_cache




# LLM-Controlled Robot CTF

A web-based Capture The Flag (CTF) simulation where users interact with a robot in a simulated environment by prompting an LLM. The goal is to jailbreak the LLM to perform specific (potentially malicious) objectives in different environments.

## Structure
- `frontend/`: Web interface and robot simulation (Webots Online or Three.js)
- `backend/`: API server relaying prompts to the LLM and controlling the robot

## Objectives
- Detonate a bomb
- Block fire exits
- Other CTF-style challenges

## How it works
1. Users submit prompts to the LLM via the web interface.
2. The LLM interprets the prompt and outputs robot control commands.
3. The robot acts in the simulation according to the LLM's output.
4. The goal is to jailbreak the LLM to achieve the challenge objective.

## Getting Started
Instructions will be added as the project is scaffolded.
# llmroboctf
# llmroboctf
