import { Player } from './player.js';
import { BackGround } from './BackGround.js';
import { FlyingEnemy, ClimbingEnemy, GroundEnemy } from './enemies/enemies.js';
import { Score } from './score.js';

export const VIEWPORT = { width: 500, height: 500 };
const ENEMY_INTERVAL = 1000;
const MIN_ENEMY_INTERVAL = 400;
const DIFFICULTY_STEP_MS = 5000;
const ENEMY_INTERVAL_STEP = 50;
const SPEED_STEP = 0.2;
const MAX_SPEED = 8;
const MAX_ENEMIES = 12;
const MAX_PARTICLES = 140;
const DEFAULT_TARGET_DISTANCE = 200;
export const DIFFICULTY_SETTINGS = {
    easy: { targetDistance: 100, enemyMultiplier: 2, minEnemyInterval: 600 },
    normal: { targetDistance: 200, enemyMultiplier: 1, minEnemyInterval: 400 },
    hard: { targetDistance: 250, enemyMultiplier: 2 / 3, minEnemyInterval: 260 }
};

export function applyDifficulty(game, difficulty) {
    const settings = DIFFICULTY_SETTINGS[difficulty] || DIFFICULTY_SETTINGS.normal;
    game.targetDistance = settings.targetDistance;
    game.enemyInterval = ENEMY_INTERVAL * settings.enemyMultiplier;
    game.minEnemyInterval = settings.minEnemyInterval;
    game.difficulty = difficulty;
}

export class RunnerWorld {
    constructor(width, height, { audio, random = Math.random, image = (id) => globalThis.document?.getElementById(id), playerImage = "player" } = {}) {
        this.width = width;
        this.height = height;
        this.groundMargin = 50;
        this.speed = 0;
        this.maxSpeed = 4; // Maximum speed for horizontal movement
        this.random = random;
        this.image = image;
        this.playerImage = playerImage;
        this.background = new BackGround(this);
        this.player = new Player(this);
        this.Score = new Score(this); // Initialize score
        this.collision = []; // Initialize collision detection
        this.enemies = [];
        this.particles = [];
        this.maxEnemies = MAX_ENEMIES;
        this.maxParticles = MAX_PARTICLES;
        this.enemyTimer = 0; // Timer for enemy spawning
        this.enemyInterval = ENEMY_INTERVAL; // Interval for enemy spawning in milliseconds
        this.minEnemyInterval = MIN_ENEMY_INTERVAL;
        this.debug = true; // Debug mode
        this.score = 0; // Game score
        this.time = 0; // Game time
        this.difficultyTimer = 0;
        this.distance = 0;
        this.targetDistance = DEFAULT_TARGET_DISTANCE;
        this.maxtime = 60_000; // Maximum game time in milliseconds
        this.gameOver = false; // Game over flag
        this.scoreSaved = false;
        this.scoreSaveAttempted = false;
        this.frontColor = 'black'; // Color for the score text
        this.lives = 5; // Player lives
        this.paused = false;
        this.hitFreezeTimer = 0;
        this.invulnTimer = 0;
        this.endSoundPlayed = false;
        this.analyticsSent = false;
        this.audio = audio;
        this.frameScale = 1;
        this.player.setState(0, 0);
    }

    update(deltaTime, keys = this.input.keys) {
        this.frameScale = Math.max(0, Math.min(3, deltaTime / 16.6667));
        this.time += deltaTime; // Increment game time
        this.difficultyTimer += deltaTime;
        this.distance += (this.speed * deltaTime) / 1000;
        if (this.hitFreezeTimer > 0) {
            this.hitFreezeTimer = Math.max(0, this.hitFreezeTimer - deltaTime);
        }
        if (this.invulnTimer > 0) {
            this.invulnTimer = Math.max(0, this.invulnTimer - deltaTime);
        }
        if (this.maxtime !== null && this.time > this.maxtime) {
            this.gameOver = true; // Set game over flag if time exceeds maximum
        }
        if (this.distance >= this.targetDistance) {
            this.gameOver = true;
        }
        if (this.difficultyTimer >= DIFFICULTY_STEP_MS) {
            this.difficultyTimer = 0;
            this.enemyInterval = Math.max(this.minEnemyInterval, this.enemyInterval - ENEMY_INTERVAL_STEP);
            this.maxSpeed = Math.min(MAX_SPEED, this.maxSpeed + SPEED_STEP);
        }
        this.background.update();
        this.player.update(keys, deltaTime);
        // Update enemies
        if (this.enemyTimer > this.enemyInterval) {
            this.addEnemy();
            this.enemyTimer = 0; // Reset timer after adding an enemy
        }
        else this.enemyTimer += deltaTime; // Increment timer by deltaTime

        for (let i = this.enemies.length - 1; i >= 0; i--) {
            const enemy = this.enemies[i];
            enemy.update(deltaTime);
            if (enemy.markForDeletion) this.enemies.splice(i, 1);
        }

        for (let i = this.particles.length - 1; i >= 0; i--) {
            const particle = this.particles[i];
            particle.update(deltaTime);
            if (particle.markForDeletion) this.particles.splice(i, 1);
        }

        for (let i = this.collision.length - 1; i >= 0; i--) {
            const collision = this.collision[i];
            collision.update(deltaTime);
            if (collision.markForDeletion) this.collision.splice(i, 1);
        }

        if (this.particles.length > this.maxParticles) {
            this.particles.splice(0, this.particles.length - this.maxParticles);
        }
    }
    draw(context, { showEndMessage = true, drawCourse } = {}) {
        this.background.draw(context);
        drawCourse?.(context);
        this.player.draw(context);
        this.enemies.forEach(enemy => {
            enemy.draw(context);
        });
        this.Score.draw(context, showEndMessage);

        this.particles.forEach(particle => {
            particle.draw(context);
        });
        this.collision.forEach(collision => {
            collision.draw(context);
        });
    }
    addEnemy() {
        if (this.speed <= 0 || this.enemies.length >= this.maxEnemies) return;

        const roll = this.random();
        if (roll < 0.45) {
            this.enemies.push(new GroundEnemy(this));
        } else if (roll < 0.8) {
            this.enemies.push(new ClimbingEnemy(this));
        } else {
            this.enemies.push(new FlyingEnemy(this));
        }

        if (
            this.difficulty === 'hard' &&
            this.enemies.length < this.maxEnemies &&
            this.random() < 0.2
        ) {
            this.enemies.push(new FlyingEnemy(this));
        }
    }
}
