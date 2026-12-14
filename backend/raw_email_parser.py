# basic input function. It will accept pasted text and return a consistent structure, even when sender and subject are missing.


import re




def extract_sender(raw_text):

    email_pattern = r"[\w.+-]+@[\w.-]+\.[a-zA-Z]{2,}"

    # Identify message headers containing a timestamp
    message_date_pattern = (
        r"\d{1,2}\s+[A-Za-z]+\s+\d{4}"
        r"\s+at\s+\d{1,2}:\s*\d{2}"
    )

    lines = raw_text.splitlines()

    # Step 1: Find timestamped message senders
    message_senders = []

    for line in lines:

        if re.search(message_date_pattern, line, re.IGNORECASE):

            matches = re.findall(email_pattern, line)

            if matches:
                message_senders.append(matches[0])

    # Prefer the sender of the latest timestamped message
    if message_senders:
        return message_senders[-1]

    # Step 2: Fallback for simpler email formats
    for line in lines:

        matches = re.findall(email_pattern, line)

        if matches:

            if "<" in line or ">" in line:
                return matches[0]

            if len(matches) == 1:
                return matches[0]

    return None





def extract_subject(raw_text):

    # Step 1: Look for a standard Subject: header
    pattern = r"(?im)^[ \t]*Subject:[ \t]*(.+)$"

    match = re.search(pattern, raw_text)

    if match:
        return match.group(1).strip()

    lines = raw_text.splitlines()

    # Step 2: Detect Gmail conversation format
    for index, line in enumerate(lines):

        if re.match(r"^\s*\d+\s+messages?\s*$", line, re.IGNORECASE):

            # Find the previous non-empty line
            for previous_line in reversed(lines[:index]):

                candidate = previous_line.strip()

                if candidate:
                    return candidate

    # Step 3: Check copied Gmail content
    if "using gmail with screen readers" not in raw_text.lower():
        return None

    # Step 4: Find the Gmail Inbox label
    for index, line in enumerate(lines):

        if line.strip().lower() == "inbox":

            for previous_line in reversed(lines[:index]):

                candidate = previous_line.strip()

                if candidate:
                    return candidate

    return None





def extract_date(raw_text):

    lines = raw_text.splitlines()

    # Step 1: Find timestamps in individual message headers
    message_date_pattern = (
        r"\b\d{1,2}\s+[A-Za-z]+\s+\d{4}"
        r"\s+at\s+\d{1,2}:\s*\d{2}\b"
    )

    message_dates = []

    for line in lines:

        match = re.search(
            message_date_pattern,
            line,
            re.IGNORECASE
        )

        if match:
            message_dates.append(match.group(0).strip())

    # Return the latest message timestamp
    if message_dates:
        return message_dates[-1]

    # Step 2: Check Gmail's displayed date format
    gmail_date_pattern = (
        r"(?im)^[ \t]*"
        r"(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)"
        r"\s+\d{1,2}\s+[A-Za-z]{3,9},"
        r"\s+\d{1,2}:\d{2}"
        r"(?:\s+\([^)]*\))?"
        r"[ \t]*$"
    )

    match = re.search(gmail_date_pattern, raw_text)

    if match:
        return match.group(0).strip()

    # Step 3: Check for a standard Date: header
    pattern = r"(?im)^[ \t]*Date:[ \t]*(.+)$"

    match = re.search(pattern, raw_text)

    if match:
        return match.group(1).strip()

    return None




def extract_email_warnings(raw_text):

    warnings = []

    warning_phrases = [
        "why is this message in spam?",
        "you have blocked",
        "this message was identified as spam",
        "report as not spam",
        "blocked sender"
    ]

    lines = raw_text.splitlines()

    for index, line in enumerate(lines):

        cleaned_line = line.strip()

        if not cleaned_line:
            continue

        lower_line = cleaned_line.lower()

        for phrase in warning_phrases:

            if phrase in lower_line:

                warning = lower_line

                # Include Gmail's spam explanation
                if phrase == "why is this message in spam?":

                    if index + 1 < len(lines):

                        next_line = lines[index + 1].strip()

                        if next_line.lower().startswith(
                            "this message is similar to messages"
                        ):
                            warning += " " + next_line.lower()

                if warning not in warnings:
                    warnings.append(warning)

                break

    return warnings





def extract_attachment_filenames(raw_text):

    attachments = []

    lines = raw_text.splitlines()

    filename_pattern = (
        r"^\s*(?:Attachments?:\s*)?"
        r"([^<>:\"/\\|?*]+\.[a-zA-Z0-9]{2,8})\s*$"
    )

    size_pattern = (
        r"^\s*\(?\d+(?:\.\d+)?\s*"
        r"(?:K|M|G|KB|MB|GB|bytes?)\)?\s*$"
    )

    for index, line in enumerate(lines):

        match = re.match(filename_pattern, line, re.IGNORECASE)

        if not match:
            continue

        filename = match.group(1).strip()

        # Ignore email addresses and URLs
        if "@" in filename or "://" in filename:
            continue

        # Check for file size on the same line
        has_size = bool(
            re.search(
                r"\(\s*\d+(?:\.\d+)?\s*(?:K|M|G|KB|MB|GB)\s*\)",
                line,
                re.IGNORECASE
            )
        )

        # Check whether the next line contains the file size
        if index + 1 < len(lines):

            if re.match(size_pattern, lines[index + 1], re.IGNORECASE):
                has_size = True

        if has_size and filename not in attachments:
            attachments.append(filename)

    return attachments


def detect_input_format(raw_text):

    text = raw_text.lower()

    # Check for Gmail interface indicators
    gmail_markers = [
        "search mail",
        "in:inbox",
        "report as not spam",
        "why is this message in spam?"
    ]

    for marker in gmail_markers:
        if marker in text:
            return "gmail_view"

    # Check for forwarded email indicators
    forwarded_markers = [
        "---------- forwarded message ---------",
        "begin forwarded message:",
        "forwarded message"
    ]

    for marker in forwarded_markers:
        if marker in text:
            return "forwarded_email"

    return "body_only"







def parse_raw_email(raw_text):

    # Step 1: Check input type
    if not isinstance(raw_text, str):
        raise TypeError("Email content must be text.")

    # Step 2: Check whether input is empty
    if not raw_text.strip():
        raise ValueError("Email content cannot be empty.")

    # Step 3: Prepare the initial email structure
    parsed_email = {
        "raw_text": raw_text,
        "sender": extract_sender(raw_text),
        "subject": extract_subject(raw_text),
        "date": extract_date(raw_text),
        "body": raw_text,
        "quoted_messages": [],
        "links": [],
        "attachments": extract_attachment_filenames(raw_text),
        "email_warnings": extract_email_warnings(raw_text),
        "input_format": detect_input_format(raw_text)
    }

    return parsed_email
