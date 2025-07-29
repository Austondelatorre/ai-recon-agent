
from openai import OpenAI
from dotenv import load_dotenv
import os

load_dotenv()

# API KEY
api_key = os.getenv("OPENAI_API_KEY")
client = OpenAI(api_key=api_key)

user_input = ""

messages = [
    {"role": "system", "content": "You are a knowledgeable AI assistant. Answer user questions clearly and helpfully. Always try to answer the actual question."}
]

while True:
    user_input= input("Ask something: ")
    if user_input.lower() in ["exit", "quit"]:
        break

    print("DEBUG: User input:", user_input)  # Confirm input

    messages.append({"role": "user", "content": user_input})

    response = client.chat.completions.create(
        model = "gpt-3.5-turbo", # can be "gpt-4" if want gpt4 and have access
        messages = messages
    ) 
    
    reply = response.choices[0].message.content
    print("AI:", reply)

    messages.append({"role": "assistant", "content": reply})


    