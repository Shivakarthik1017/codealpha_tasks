/**
 * CodeAlpha - Phishing Awareness Training
 * Interactive JavaScript - Quiz Engine, Animations, Checklist
 * Copyright (c) 2026 CodeAlpha
 */

// ============================================================
// QUIZ DATA - 10 Questions
// ============================================================
const quizData = [
    {
        question: "What is the most common method used in phishing attacks?",
        options: [
            "Phone calls",
            "Fake SMS messages",
            "Deceptive emails",
            "Social media posts"
        ],
        correct: 2,
        explanation: "Email phishing is the most common form, with over 3.4 billion phishing emails sent daily worldwide."
    },
    {
        question: "What does 'vishing' refer to?",
        options: [
            "Video phishing",
            "Voice phishing over phone calls",
            "Visual phishing through images",
            "Virus phishing through attachments"
        ],
        correct: 1,
        explanation: "Vishing (voice phishing) uses phone calls where attackers impersonate legitimate organizations to extract sensitive information."
    },
    {
        question: "Which of these is a sign of a phishing email?",
        options: [
            "Professional company logo",
            "Personalized greeting with your name",
            "Urgent request to verify account details",
            "Correct spelling and grammar"
        ],
        correct: 2,
        explanation: "Phishing emails often create false urgency, threatening account closure or legal action to pressure you into acting quickly without thinking."
    },
    {
        question: "What should you do before clicking a link in an email?",
        options: [
            "Click it to see where it goes",
            "Hover over it to preview the URL",
            "Forward it to friends first",
            "Copy and paste it directly"
        ],
        correct: 1,
        explanation: "Always hover over links to see the actual URL. If the displayed URL doesn't match the destination, it's likely a phishing attempt."
    },
    {
        question: "What is spear phishing?",
        options: [
            "Mass emails sent to random people",
            "Phishing targeting specific individuals or organizations",
            "Phishing through SMS messages",
            "A type of computer virus"
        ],
        correct: 1,
        explanation: "Spear phishing is a targeted attack where criminals research their victims and create personalized messages that appear highly legitimate."
    },
    {
        question: "Which authentication method is most secure?",
        options: [
            "Password only",
            "Password + SMS code",
            "Multi-Factor Authentication (MFA)",
            "Security question only"
        ],
        correct: 2,
        explanation: "MFA provides multiple layers of protection. Even if your password is compromised, attackers cannot access your account without the second factor."
    },
    {
        question: "What is the best password practice?",
        options: [
            "Use the same password for all accounts",
            "Use short, simple passwords",
            "Use unique, complex passwords for each account",
            "Share passwords with trusted friends"
        ],
        correct: 2,
        explanation: "Using unique, complex passwords for each account ensures that if one account is compromised, others remain safe."
    },
    {
        question: "What is 'smishing'?",
        options: [
            "Phishing through social media",
            "Phishing through SMS/text messages",
            "Phishing through email",
            "Phishing through malware"
        ],
        correct: 1,
        explanation: "Smishing (SMS phishing) uses text messages with malicious links or requests for personal information, often posing as banks or delivery services."
    },
    {
        question: "How can you verify a website is legitimate before entering credentials?",
        options: [
            "Check if the design looks professional",
            "Look for HTTPS and verify the domain name",
            "See if the site has a privacy policy",
            "Check if the page loads quickly"
        ],
        correct: 1,
        explanation: "Always check for HTTPS (lock icon) and verify the exact domain name. Phishing sites often use misspelled domains (e.g., go0gle.com)."
    },
    {
        question: "What should you do if you receive a suspicious email at work?",
        options: [
            "Reply asking if it's legitimate",
            "Forward it to your IT security team",
            "Delete it and ignore it",
            "Click the link to investigate"
        ],
        correct: 1,
        explanation: "Always report suspicious emails to your IT/security team. They can investigate and warn other employees about the threat."
    }
];

// ============================================================
// QUIZ ENGINE
// ============================================================
let currentQuestion = 0;
let score = 0;
let userAnswers = [];
let quizActive = false;

// DOM Elements
const quizStart = document.getElementById('quizStart');
const quizActiveEl = document.getElementById('quizActive');
const quizResult = document.getElementById('quizResult');
const progressBar = document.getElementById('progressBar');
const progressText = document.getElementById('progressText');
const liveScore = document.getElementById('liveScore');
const questionText = document.getElementById('questionText');
const quizOptions = document.getElementById('quizOptions');
const quizFeedback = document.getElementById('quizFeedback');
const nextBtn = document.getElementById('nextBtn');

function startQuiz() {
    currentQuestion = 0;
    score = 0;
    userAnswers = [];
    quizActive = true;

    quizStart.classList.add('hidden');
    quizResult.classList.add('hidden');
    quizActiveEl.classList.remove('hidden');

    showQuestion();
}

function showQuestion() {
    const q = quizData[currentQuestion];
    questionText.textContent = q.question;
    progressBar.style.setProperty('--progress', `${((currentQuestion + 1) / quizData.length) * 100}%`);
    // Update progress bar width via pseudo-element workaround
    document.querySelector('.quiz-progress-bar::after').style.width = `${((currentQuestion + 1) / quizData.length) * 100}%`;

    progressText.textContent = `Question ${currentQuestion + 1} of ${quizData.length}`;
    liveScore.textContent = score;

    // Clear previous
    quizOptions.innerHTML = '';
    quizFeedback.classList.add('hidden');
    nextBtn.classList.add('hidden');

    q.options.forEach((option, index) => {
        const btn = document.createElement('button');
        btn.className = 'quiz-option';
        btn.textContent = `${String.fromCharCode(65 + index)}. ${option}`;
        btn.dataset.index = index;
        btn.addEventListener('click', () => selectOption(index));
        quizOptions.appendChild(btn);
    });
}

function selectOption(index) {
    if (!quizActive) return;

    const q = quizData[currentQuestion];
    const options = quizOptions.querySelectorAll('.quiz-option');

    // Disable all options
    options.forEach(opt => opt.classList.add('disabled'));
    quizActive = false;

    // Mark selected
    const selected = options[index];
    const correctIndex = q.correct;

    if (index === correctIndex) {
        selected.classList.add('correct');
        quizFeedback.textContent = `✓ Correct! ${q.explanation}`;
        quizFeedback.className = 'quiz-feedback feedback-correct';
        score++;
    } else {
        selected.classList.add('wrong');
        options[correctIndex].classList.add('correct');
        quizFeedback.textContent = `✗ Wrong! ${q.explanation}`;
        quizFeedback.className = 'quiz-feedback feedback-wrong';
    }

    userAnswers[currentQuestion] = {
        selected: index,
        correct: index === correctIndex
    };

    quizFeedback.classList.remove('hidden');
    liveScore.textContent = score;

    // Show next button or finish
    nextBtn.textContent = currentQuestion === quizData.length - 1 ? 'Finish Quiz' : 'Next →';
    nextBtn.classList.remove('hidden');
}

function nextQuestion() {
    currentQuestion++;

    if (currentQuestion >= quizData.length) {
        showResult();
        return;
    }

    quizActive = true;
    showQuestion();
}

function showResult() {
    quizActiveEl.classList.add('hidden');
    quizResult.classList.remove('hidden');

    const percentage = Math.round((score / quizData.length) * 100);
    const passed = percentage >= 80;

    document.getElementById('finalScore').textContent = `${score}/${quizData.length}`;
    document.getElementById('correctCount').textContent = score;
    document.getElementById('wrongCount').textContent = quizData.length - score;
    document.getElementById('percentage').textContent = `${percentage}%`;

    const resultIcon = document.getElementById('resultIcon');
    const resultTitle = document.getElementById('resultTitle');
    const resultText = document.getElementById('resultText');

    if (passed) {
        resultIcon.className = 'result-icon passed';
        resultIcon.innerHTML = '<i class="fas fa-trophy"></i>';
        resultTitle.textContent = 'Congratulations! You Passed!';
        resultText.innerHTML = `You scored <span>${score}/${quizData.length}</span> - Excellent phishing awareness!`;
    } else {
        resultIcon.className = 'result-icon failed';
        resultIcon.innerHTML = '<i class="fas fa-times-circle"></i>';
        resultTitle.textContent = 'Keep Learning!';
        resultText.innerHTML = `You scored <span>${score}/${quizData.length}</span> - Review the material and try again.`;
    }
}

function showReview() {
    // Simple review: Alert with correct answers
    let reviewText = 'Answer Review:\n\n';
    quizData.forEach((q, i) => {
        reviewText += `Q${i + 1}: ${q.question}\n`;
        reviewText += `Correct Answer: ${String.fromCharCode(65 + q.correct)}. ${q.options[q.correct]}\n`;
        reviewText += `You answered: ${userAnswers[i] && userAnswers[i].correct ? '✓ Correct' : '✗ Wrong'}\n\n`;
    });
    alert(reviewText);
}

// ============================================================
// NAVIGATION
// ============================================================
const navToggle = document.getElementById('navToggle');
const navMenu = document.getElementById('navMenu');
const navbar = document.getElementById('navbar');

navToggle.addEventListener('click', () => {
    navMenu.classList.toggle('active');
});

// Close nav on link click
document.querySelectorAll('.nav-link').forEach(link => {
    link.addEventListener('click', () => {
        navMenu.classList.remove('active');
    });
});

// Nav scroll effect
window.addEventListener('scroll', () => {
    if (window.scrollY > 100) {
        navbar.classList.add('scrolled');
    } else {
        navbar.classList.remove('scrolled');
    }
});

// ============================================================
// HERO STATS ANIMATION COUNTER
// ============================================================
function animateCounter(element, target, duration = 2000) {
    const start = performance.now();

    function update(currentTime) {
        const elapsed = currentTime - start;
        const progress = Math.min(elapsed / duration, 1);
        const current = progress * target;

        if (target < 1) {
            element.textContent = current.toFixed(1);
        } else {
            element.textContent = Math.floor(current);
        }

        if (progress < 1) {
            requestAnimationFrame(update);
        } else {
            if (target < 1) {
                element.textContent = target.toFixed(1);
            } else {
                element.textContent = Math.floor(target);
            }
        }
    }

    requestAnimationFrame(update);
}

// Trigger counter animation on scroll into view
const observerOptions = {
    threshold: 0.5
};

const statsObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
        if (entry.isIntersecting) {
            const statNumbers = document.querySelectorAll('.stat-number');
            statNumbers.forEach(stat => {
                const target = parseFloat(stat.dataset.target);
                animateCounter(stat, target);
            });
            statsObserver.unobserve(entry.target);
        }
    });
}, observerOptions);

const heroStats = document.querySelector('.hero-stats');
if (heroStats) {
    statsObserver.observe(heroStats);
}

// ============================================================
// CHECKLIST PROGRESS
// ============================================================
const checklistCheckboxes = document.querySelectorAll('.checklist-checkbox');
const checklistProgress = document.getElementById('checklistProgress');
const checklistCount = document.getElementById('checklistCount');

checklistCheckboxes.forEach((checkbox, index) => {
    checkbox.addEventListener('change', updateChecklistProgress);
});

function updateChecklistProgress() {
    const total = checklistCheckboxes.length;
    const checked = document.querySelectorAll('.checklist-checkbox:checked').length;
    const percentage = (checked / total) * 100;

    checklistProgress.style.setProperty('width', `${percentage}%`);
    checklistCount.textContent = `${checked}/${total} completed`;
}

// ============================================================
// SCROLL REVEAL ANIMATIONS
// ============================================================
const revealElements = document.querySelectorAll('.section, .type-card, .identify-card, .protection-card, .example-card');

const revealObserver = new IntersectionObserver((entries) => {
    entries.forEach(entry => {
        if (entry.isIntersecting) {
            entry.target.classList.add('reveal', 'visible');
            revealObserver.unobserve(entry.target);
        }
    });
}, { threshold: 0.1 });

revealElements.forEach(el => {
    el.classList.add('reveal');
    revealObserver.observe(el);
});

// ============================================================
// QUIZ PROGRESS BAR FIX (CSS custom property)
// ============================================================
// Override the progress bar width using a class approach
document.addEventListener('DOMContentLoaded', () => {
    // Initialize progress bar style
    const style = document.createElement('style');
    style.textContent = `
        .quiz-progress-bar::after {
            width: var(--progress, 10%);
        }
    `;
    document.head.appendChild(style);
});

console.log('🚀 CodeAlpha Phishing Awareness Training loaded successfully!');
console.log('📚 Stay safe online - Don\'t take the bait!');