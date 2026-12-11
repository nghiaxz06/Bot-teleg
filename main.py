import os
import logging
from openai import AsyncOpenAI
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters

# --- LẤY KEY TỪ RAILWAY VARIABLES ---
BOT_TOKEN = os.getenv("BOT_TOKEN")
AI_KEY = os.getenv("AI_KEY")

# --- CẤU HÌNH GROQ API ---
AI_URL = "https://api.groq.com/openai/v1" 
MODEL = "llama3-8b-8192" 

# Khởi tạo AI Client
ai_client = AsyncOpenAI(api_key=AI_KEY, base_url=AI_URL)
user_histories = {}

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    user_histories[user.id] = []
    await update.message.reply_text(
        f"Xin chào <b>{user.first_name}</b>! 👋\n"
        f"Anh đang nói chuyện với AI của <b>Nghiaxz Dev</b>.\n"
        f"Gõ tin nhắn để chat nhé!", 
        parse_mode="HTML"
    )

async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    user_message = update.message.text
    await context.bot.send_chat_action(chat_id=update.effective_chat.id, action="typing")

    if user_id not in user_histories: 
        user_histories[user_id] = []
    
    history = user_histories[user_id]
    history.append({"role": "user", "content": user_message})
    
    # Giới hạn bộ nhớ 10 câu để đỡ tốn token
    if len(history) > 10: 
        history = history[-10:]

    try:
        response = await ai_client.chat.completions.create(
            model=MODEL,
            messages=[
                {"role": "system", "content": "Mày là AI Nghiaxz Dev. Trả lời ngắn gọn, thân thiện, xưng mày tao, nói chuyện thoải mái."}
            ] + history
        )
        
        bot_reply = response.choices[0].message.content
        history.append({"role": "assistant", "content": bot_reply})
        user_histories[user_id] = history
        
        await update.message.reply_text(bot_reply, parse_mode="Markdown")
        
    except Exception as e:
        # Nếu có lỗi, bot sẽ in thẳng lỗi ra Telegram để mày biết đường sửa
        await update.message.reply_text(f"⚠️ Lỗi API: {str(e)}")

def main() -> None:
    # Kiểm tra xem đã nhét key vào Variables chưa
    if not BOT_TOKEN or not AI_KEY:
        print("LỖI: Mày chưa nhét BOT_TOKEN hoặc AI_KEY vào Variables trên Railway!")
        return

    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    print("Bot Nghiaxz Dev đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__ == "__main__":
    main()