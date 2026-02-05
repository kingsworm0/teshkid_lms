import { Plugin } from 'vite';
import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import path from 'path';

// Load env from backend directory if not in root
dotenv.config({ path: path.resolve(__dirname, '../backend/.env') });

const prisma = new PrismaClient();
const JWT_SECRET = process.env.JWT_SECRET || "secret";

export function viteApiPlugin(): Plugin {
    return {
        name: 'vite-api-plugin',
        configureServer(server) {
            const app = express();
            app.use(cors());
            app.use(express.json());

            // Helper to authenticate
            const authenticateToken = (req: any, res: any, next: any) => {
                const authHeader = req.headers['authorization'];
                const token = authHeader && authHeader.split(' ')[1];
                if (!token) return res.sendStatus(401);

                jwt.verify(token, JWT_SECRET, (err: any, user: any) => {
                    if (err) return res.sendStatus(403);
                    req.user = user;
                    next();
                });
            };

            const requireAdmin = (req: any, res: any, next: any) => {
                if (req.user?.role !== 'ADMIN') return res.status(403).json({ message: "Admin access required" });
                next();
            };

            // AUTH ROUTES
            app.post('/api/auth/signup', async (req: any, res: any) => {
                try {
                    const { email, password, name } = req.body;
                    const hashedPassword = await bcrypt.hash(password, 10);
                    const user = await prisma.user.create({
                        data: { email, password: hashedPassword, name, role: "STUDENT" },
                    });
                    const token = jwt.sign({ userId: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: "24h" });
                    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
                } catch (error) {
                    res.status(400).json({ message: "User already exists or invalid data" });
                }
            });

            app.post('/api/auth/login', async (req: any, res: any) => {
                try {
                    const { email, password } = req.body;
                    const user = await prisma.user.findUnique({ where: { email } });
                    if (!user || !(await bcrypt.compare(password, user.password))) {
                        return res.status(401).json({ message: "Invalid credentials" });
                    }
                    const token = jwt.sign({ userId: user.id, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: "24h" });
                    res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
                } catch (error) {
                    res.status(500).json({ error: "Error logging in" });
                }
            });

            app.get('/api/auth/me', authenticateToken, async (req: any, res) => {
                const user = await prisma.user.findUnique({ where: { id: req.user.userId } });
                if (!user) return res.status(404).json({ message: "User not found" });
                res.json({ id: user.id, name: user.name, email: user.email, role: user.role });
            });

            // COURSE ROUTES
            app.get('/api/courses', async (req: any, res: any) => {
                const courses = await prisma.course.findMany({
                    include: { _count: { select: { modules: true, enrollments: true } } }
                });
                res.json(courses.map(c => ({ ...c, modules: c._count.modules, students: c._count.enrollments })));
            });

            app.get('/api/courses/:id', async (req: any, res: any) => {
                const course = await prisma.course.findUnique({
                    where: { id: req.params.id },
                    include: { modules: { include: { lessons: true }, orderBy: { order: 'asc' } } }
                });
                if (!course) return res.status(404).json({ message: 'Course not found' });
                res.json(course);
            });

            // ADMIN ROUTES
            app.get('/api/admin/stats', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const totalUsers = await prisma.user.count({ where: { role: "STUDENT" } });
                    const totalCourses = await prisma.course.count();
                    const totalEnrollments = await prisma.enrollment.count();
                    res.json({ totalUsers, totalCourses, totalEnrollments, totalRevenue: 0, recentActivity: [] });
                } catch (error) {
                    res.status(500).json({ error: "Error fetching stats" });
                }
            });

            app.get('/api/admin/users', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const users = await prisma.user.findMany({
                        include: { enrollments: true },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(users.map((u: any) => ({
                        id: u.id, name: u.name, email: u.email, role: u.role,
                        createdAt: u.createdAt, enrollmentsCount: u.enrollments.length
                    })));
                } catch (error) {
                    res.status(500).json({ error: "Error fetching users" });
                }
            });

            app.get('/api/admin/courses', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const courses = await prisma.course.findMany({
                        include: { _count: { select: { modules: true, enrollments: true } } },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(courses.map((c: any) => ({
                        id: c.id, title: c.title, instructor: c.instructor, level: c.level,
                        price: c.price, modulesCount: c._count.modules, students: c._count.enrollments, createdAt: c.createdAt
                    })));
                } catch (error) {
                    res.status(500).json({ error: "Error fetching admin courses" });
                }
            });

            // MESSAGES
            app.get('/api/admin/messages', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const messages = await prisma.message.findMany({
                        include: { user: { select: { id: true, name: true, email: true } } },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(messages);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching messages" });
                }
            });

            app.post('/api/admin/messages/:id/reply', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const { reply } = req.body;
                    const updated = await prisma.message.update({
                        where: { id },
                        data: { reply, isRead: true }
                    });
                    res.json(updated);
                } catch (error) {
                    res.status(500).json({ error: "Error replying to message" });
                }
            });

            app.post('/api/messages', authenticateToken, async (req: any, res: any) => {
                try {
                    const { subject, content } = req.body;
                    const message = await prisma.message.create({
                        data: {
                            userId: req.user.userId,
                            subject,
                            content
                        }
                    });
                    res.json(message);
                } catch (error) {
                    res.status(500).json({ error: "Error sending message" });
                }
            });

            // ANNOUNCEMENTS
            app.get('/api/announcements', async (req: any, res: any) => {
                try {
                    const announcements = await prisma.announcement.findMany({
                        where: { isActive: true },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(announcements);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching announcements" });
                }
            });

            app.post('/api/admin/announcements', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const { title, content, type } = req.body;
                    const announcement = await prisma.announcement.create({
                        data: { title, content, type: type || 'info' }
                    });
                    res.json(announcement);
                } catch (error) {
                    res.status(500).json({ error: "Error creating announcement" });
                }
            });

            app.delete('/api/admin/announcements/:id', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    await prisma.announcement.delete({ where: { id: req.params.id } });
                    res.json({ success: true });
                } catch (error) {
                    res.status(500).json({ error: "Error deleting announcement" });
                }
            });

            // COURSE CONTENT
            app.get('/api/admin/content', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const content = await prisma.courseContent.findMany({
                        include: { course: { select: { id: true, title: true } } },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(content);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching content" });
                }
            });

            app.post('/api/admin/content', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const { courseId, title, description, fileUrl, fileType } = req.body;
                    const content = await prisma.courseContent.create({
                        data: {
                            courseId: courseId || null,
                            title,
                            description,
                            fileUrl,
                            fileType,
                            uploadedBy: req.user.userId
                        }
                    });
                    res.json(content);
                } catch (error) {
                    res.status(500).json({ error: "Error uploading content" });
                }
            });

            app.delete('/api/admin/content/:id', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    await prisma.courseContent.delete({ where: { id: req.params.id } });
                    res.json({ success: true });
                } catch (error) {
                    res.status(500).json({ error: "Error deleting content" });
                }
            });

            // ENROLLMENT MANAGEMENT
            app.post('/api/admin/enrollments', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const { userId, courseId } = req.body;
                    const enrollment = await prisma.enrollment.create({
                        data: { userId, courseId, progress: 0 }
                    });
                    res.json(enrollment);
                } catch (error) {
                    res.status(500).json({ error: "Error creating enrollment" });
                }
            });

            app.delete('/api/admin/enrollments/:id', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    await prisma.enrollment.delete({ where: { id: req.params.id } });
                    res.json({ success: true });
                } catch (error) {
                    res.status(500).json({ error: "Error deleting enrollment" });
                }
            });

            app.put('/api/admin/enrollments/:id', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const { progress } = req.body;
                    const updated = await prisma.enrollment.update({
                        where: { id: req.params.id },
                        data: { progress: Number(progress) }
                    });
                    res.json(updated);
                } catch (error) {
                    res.status(500).json({ error: "Error updating enrollment" });
                }
            });

            // PROGRESS TRACKING
            app.get('/api/admin/progress', authenticateToken, requireAdmin, async (req: any, res: any) => {
                try {
                    const enrollments = await prisma.enrollment.findMany({
                        include: {
                            user: { select: { id: true, name: true, email: true } },
                            course: { select: { id: true, title: true } }
                        },
                        orderBy: { updatedAt: 'desc' }
                    });
                    res.json(enrollments);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching progress" });
                }
            });

            // STUDENT LEARNING ENDPOINTS

            // Get course with learning data
            app.get('/api/courses/:id/learn', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const course = await prisma.course.findUnique({
                        where: { id },
                        include: {
                            modules: {
                                include: {
                                    lessons: {
                                        include: {
                                            progress: {
                                                where: { userId: req.user.userId }
                                            }
                                        }
                                    },
                                    quizzes: true,
                                    assignments: true
                                },
                                orderBy: { order: 'asc' }
                            }
                        }
                    });
                    res.json(course);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching course" });
                }
            });

            // Mark lesson as complete
            app.post('/api/lessons/:id/complete', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const { timeSpent, lastPosition } = req.body;

                    const progress = await prisma.lessonProgress.upsert({
                        where: {
                            userId_lessonId: {
                                userId: req.user.userId,
                                lessonId: id
                            }
                        },
                        update: {
                            completed: true,
                            timeSpent: timeSpent || 0,
                            lastPosition: lastPosition || 0
                        },
                        create: {
                            userId: req.user.userId,
                            lessonId: id,
                            completed: true,
                            timeSpent: timeSpent || 0,
                            lastPosition: lastPosition || 0
                        }
                    });

                    res.json(progress);
                } catch (error) {
                    res.status(500).json({ error: "Error updating progress" });
                }
            });

            // Update lesson progress (for video position)
            app.put('/api/lessons/:id/progress', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const { timeSpent, lastPosition } = req.body;

                    const progress = await prisma.lessonProgress.upsert({
                        where: {
                            userId_lessonId: {
                                userId: req.user.userId,
                                lessonId: id
                            }
                        },
                        update: {
                            timeSpent: timeSpent || 0,
                            lastPosition: lastPosition || 0
                        },
                        create: {
                            userId: req.user.userId,
                            lessonId: id,
                            timeSpent: timeSpent || 0,
                            lastPosition: lastPosition || 0
                        }
                    });

                    res.json(progress);
                } catch (error) {
                    res.status(500).json({ error: "Error updating progress" });
                }
            });

            // Get quiz with questions
            app.get('/api/quizzes/:id', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const quiz = await prisma.quiz.findUnique({
                        where: { id },
                        include: {
                            questions: {
                                orderBy: { order: 'asc' },
                                select: {
                                    id: true,
                                    question: true,
                                    questionType: true,
                                    options: true,
                                    points: true,
                                    order: true
                                    // Don't send correctAnswer or explanation
                                }
                            }
                        }
                    });
                    res.json(quiz);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching quiz" });
                }
            });

            // Submit quiz
            app.post('/api/quizzes/:id/submit', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const { answers, timeSpent } = req.body;

                    // Get quiz with questions
                    const quiz = await prisma.quiz.findUnique({
                        where: { id },
                        include: { questions: true }
                    });

                    if (!quiz) {
                        return res.status(404).json({ error: "Quiz not found" });
                    }

                    // Calculate score
                    let totalPoints = 0;
                    let earnedPoints = 0;
                    const results: any = {};

                    quiz.questions.forEach((q) => {
                        totalPoints += q.points;
                        const userAnswer = answers[q.id];
                        const isCorrect = userAnswer === q.correctAnswer;
                        if (isCorrect) {
                            earnedPoints += q.points;
                        }
                        results[q.id] = {
                            correct: isCorrect,
                            correctAnswer: q.correctAnswer,
                            explanation: q.explanation
                        };
                    });

                    const score = Math.round((earnedPoints / totalPoints) * 100);
                    const passed = score >= quiz.passingScore;

                    // Save attempt
                    const attempt = await prisma.quizAttempt.create({
                        data: {
                            userId: req.user.userId,
                            quizId: id,
                            answers: JSON.stringify(answers),
                            score,
                            passed,
                            timeSpent: timeSpent || 0
                        }
                    });

                    res.json({
                        attemptId: attempt.id,
                        score,
                        passed,
                        results
                    });
                } catch (error) {
                    res.status(500).json({ error: "Error submitting quiz" });
                }
            });

            // Get student's own progress
            app.get('/api/student/progress', authenticateToken, async (req: any, res: any) => {
                try {
                    const enrollments = await prisma.enrollment.findMany({
                        where: { userId: req.user.userId },
                        include: {
                            course: {
                                include: {
                                    modules: {
                                        include: {
                                            lessons: {
                                                include: {
                                                    progress: {
                                                        where: { userId: req.user.userId }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    });

                    // Calculate progress for each course
                    const progressData = enrollments.map((enrollment) => {
                        const totalLessons = enrollment.course.modules.reduce(
                            (acc, mod) => acc + mod.lessons.length,
                            0
                        );
                        const completedLessons = enrollment.course.modules.reduce(
                            (acc, mod) => acc + mod.lessons.filter(l => l.progress[0]?.completed).length,
                            0
                        );
                        const progress = totalLessons > 0 ? Math.round((completedLessons / totalLessons) * 100) : 0;

                        return {
                            ...enrollment,
                            calculatedProgress: progress,
                            totalLessons,
                            completedLessons
                        };
                    });

                    res.json(progressData);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching progress" });
                }
            });

            // Notes
            app.post('/api/notes', authenticateToken, async (req: any, res: any) => {
                try {
                    const { lessonId, content, timestamp } = req.body;
                    const note = await prisma.note.create({
                        data: {
                            userId: req.user.userId,
                            lessonId,
                            content,
                            timestamp
                        }
                    });
                    res.json(note);
                } catch (error) {
                    res.status(500).json({ error: "Error creating note" });
                }
            });

            app.get('/api/lessons/:id/notes', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const notes = await prisma.note.findMany({
                        where: {
                            lessonId: id,
                            userId: req.user.userId
                        },
                        orderBy: { createdAt: 'desc' }
                    });
                    res.json(notes);
                } catch (error) {
                    res.status(500).json({ error: "Error fetching notes" });
                }
            });

            // Assignment submission
            app.post('/api/assignments/:id/submit', authenticateToken, async (req: any, res: any) => {
                try {
                    const { id } = req.params;
                    const { content, fileUrl } = req.body;

                    const submission = await prisma.assignmentSubmission.upsert({
                        where: {
                            assignmentId_userId: {
                                assignmentId: id,
                                userId: req.user.userId
                            }
                        },
                        update: {
                            content,
                            fileUrl,
                            submittedAt: new Date()
                        },
                        create: {
                            assignmentId: id,
                            userId: req.user.userId,
                            content,
                            fileUrl
                        }
                    });

                    res.json(submission);
                } catch (error) {
                    res.status(500).json({ error: "Error submitting assignment" });
                }
            });

            // Fallback for other /api routes if needed, or just let them 404

            server.middlewares.use(app);
        },
    };
}
