"""PassGuard web UI. Passwords are never logged or written to disk."""
import streamlit as st

from passguard import (
    check_pwned, estimate_crack_time, generate_passphrase,
    load_common_passwords, score_password,
)


def show_report(pw):
    """Run strength and breach checks on pw and show the results."""
    score, rating, tips, entropy, patterns = score_password(pw, load_common_passwords())
    st.progress(score / 6, text=f"{rating} ({score}/6)")
    st.write(f"**Entropy:** {entropy:.1f} bits (character-based upper estimate)")
    st.write(f"**Time to crack:** {estimate_crack_time(entropy)}")
    for pattern in patterns:
        st.warning(pattern)
    for tip in tips:
        st.write(f"- {tip}")

    # use_cache=False: nothing derived from the password goes to disk
    breach = check_pwned(pw, use_cache=False)
    if breach["error"]:
        st.info(breach["error"])
    elif breach["breached"]:
        st.error(f"Found in known data breaches {breach['count']:,} times. Do not use it.")
    else:
        st.success("Not found in any known breach.")


st.title("🔐 PassGuard")
st.caption("Use sample passwords only, never a real one.")

st.header("Passphrase generator")
num_words = st.slider("Number of words", 3, 8, 5)
separator = st.selectbox("Separator", ["-", ".", "_", " "],
                         format_func=lambda s: "space" if s == " " else s)
if st.button("Generate"):
    try:
        st.session_state["phrase"] = generate_passphrase(num_words, separator)
    except ValueError as err:
        st.error(str(err))
if "phrase" in st.session_state:
    st.code(st.session_state["phrase"], language=None)  # has a copy button
    show_report(st.session_state["phrase"])

st.header("Password checker")
password = st.text_input("Password", type="password")
if st.button("Check") and password:
    show_report(password)

with st.expander("How is my password protected?"):
    st.write("Only the first 5 characters of the password's SHA-1 hash are sent "
             "to the breach service (k-anonymity), never the password itself.")
