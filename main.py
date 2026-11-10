import os
import sys
from dotenv import load_dotenv

# Ensure Windows terminal prints UTF-8 characters without cp1252 errors
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8")

# 1. Load environment variables from .env
load_dotenv()


def get_llm():
    """Returns an active LangChain ChatModel based on available API keys."""
    # Option A: Groq (Recommended if OpenAI credits are exhausted)
    if os.getenv("GROQ_API_KEY"):
        from langchain_groq import ChatGroq

        print("[INFO] Using Groq (openai/gpt-oss-20b)")
        return ChatGroq(
            model="openai/gpt-oss-20b",
            api_key=os.getenv("GROQ_API_KEY"),
            temperature=0.7,
        )

    # Option B: OpenAI
    if os.getenv("OPENAI_API_KEY"):
        from langchain_openai import ChatOpenAI

        print("[INFO] Using OpenAI (gpt-4o-mini)")
        return ChatOpenAI(
            model="gpt-4o-mini",
            api_key=os.getenv("OPENAI_API_KEY"),
        )

    raise ValueError("No valid API key found. Please check your .env file.")


def main():
    llm = get_llm()
    prompt = "Who is the Prime Minister of India?"

    print(f"\nUser: {prompt}\n")
    response = llm.invoke(prompt)
    print(f"Assistant: {response.content}")


if __name__ == "__main__":
    main()
