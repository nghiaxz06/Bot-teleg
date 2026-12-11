import os
import logging
from openai import AsyncOpenAI
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters

# Đã nhét thẳng Key vào đây để đéo bao giờ bị lỗi môi trường
BOT_TOKEN = "8927851164:AAHesbpI7l35bQK3lipsXGchSM1ZZPHcYxQ"
AI_KEY = "sk-orca-UzqzH1wHTWtVefD3OpYa54IHmUaymA8NNFrj0U19U8a"

# Cấu hình OrcaRouter
AI_URL = "https://api.orcarouter.ai/v1" 
MODEL = "deepseek/deepseek-v4-flash-free" 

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
    
    # Giới hạn bộ nhớ để đỡ tốn token của model free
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
        
        # Gửi kết quả, nếu lỗi Markdown thì tự động fallback
        try:
            await update.message.reply_text(bot_reply, parse_mode="Markdown")
        except Exception:
            await update.message.reply_text(bot_reply)
        
    except Exception as e:
        # In thẳng lỗi ra Telegram nếu có biến
        await update.message.reply_text(f"⚠️ Lỗi API: {str(e)}")

def main() -> None:
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    
    print("Bot Nghiaxz Dev đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__ == "__main__":
    main()