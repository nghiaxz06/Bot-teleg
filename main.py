import logging
from openai import AsyncOpenAI
from telegram import Update
from telegram.ext import Application, CommandHandler, MessageHandler, ContextTypes, filters

BOT_TOKEN = "8927851164:AAHesbpI7l35bQK3lipsXGchSM1ZZPHcYxQ"
AI_KEY = "sk-xt-2f6b9f211783e2ede0371cb495fa41ce20e48af296d962f8"

ai_client = AsyncOpenAI(api_key=AI_KEY, base_url="https://api.xkiro.com/v1")
user_histories = {}

async def start(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user = update.effective_user
    user_histories[user.id] = []
    await update.message.reply_text(f"Xin chào <b>{user.first_name}</b>! 👋\nAnh đang nói chuyện với AI của <b>Nghiaxz Dev</b>.\nGõ tin nhắn để chat nhé!", parse_mode="HTML")

async def chat_ai(update: Update, context: ContextTypes.DEFAULT_TYPE) -> None:
    user_id = update.effective_user.id
    user_message = update.message.text
    await context.bot.send_chat_action(chat_id=update.effective_chat.id, action="typing")

    if user_id not in user_histories: user_histories[user_id] = []
    history = user_histories[user_id]
    history.append({"role": "user", "content": user_message})
    if len(history) > 10: history = history[-10:]

    try:
        response = await ai_client.chat.completions.create(
            model="qwen/qwen3.8-max:free",
            messages=[{"role": "system", "content": "Mày là AI Nghiaxz Dev. Trả lời ngắn gọn."}] + history
        )
        bot_reply = response.choices[0].message.content
        history.append({"role": "assistant", "content": bot_reply})
        user_histories[user_id] = history
        await update.message.reply_text(bot_reply, parse_mode="Markdown")
    except Exception as e:
        await update.message.reply_text(f"⚠️ Lỗi API: {str(e)}")

def main() -> None:
    app = Application.builder().token(BOT_TOKEN).build()
    app.add_handler(CommandHandler("start", start))
    app.add_handler(MessageHandler(filters.TEXT & ~filters.COMMAND, chat_ai))
    print("Bot đang chạy...")
    app.run_polling(allowed_updates=Update.ALL_TYPES)

if __name__ == "__main__":
    main()
