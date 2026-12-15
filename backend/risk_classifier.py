# Classify Low, Medium or High 


def classify_risk(score):
    
    # Validate the score
    if not isinstance(score, (int, float)) or isinstance(score, bool):
        raise ValueError("Score must be a number.")

    if not 0 <= score <= 100:
        raise ValueError("Score must be between 0 and 100.")

    # Classify the risk level
    if score < 30:
        return "Low"

    elif score < 60:
        return "Medium"

    else:
        return "High"
    
    