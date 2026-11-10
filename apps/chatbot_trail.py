import os
import sys
from dotenv import find_dotenv, load_dotenv
from langchain_groq import ChatGroq

# Ensure Windows terminal prints UTF-8 characters properly
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

# 1. Load environment variables (.env from root or parent directory)
load_dotenv(find_dotenv())

# 2. Initialize Groq Chat Model
llm = ChatGroq(
    model="openai/gpt-oss-20b",
    api_key=os.getenv("GROQ_API_KEY"),
    temperature=0.7,
)

print("\n" + "="*50)
print("🤖 Groq Chatbot is ready! (Type 'quit', 'exit', or 'bye' to stop)")
print("="*50 + "\n")

# 3. Interactive Chat Loop
while True:
    try:
        query = input("You: ").strip()

        if not query:
            continue

        if query.lower() in ["quit", "exit", "bye"]:
            print("Bot: Goodbye! Have a great day! 👋\n")
            break

        response = llm.invoke(query)
        print(f"\nBot: {response.content}\n")

    except KeyboardInterrupt:
        print("\n\nSession terminated by user. Goodbye! 👋\n")
        break
    except Exception as e:
        print(f"\n[ERROR] {e}\n")
