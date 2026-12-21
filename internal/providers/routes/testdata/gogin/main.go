// Synthetic test data for the routes extractor.
package main

import "github.com/gin-gonic/gin"

func main() {
	r := gin.Default()
	r.GET("/ping", ping)
	v1 := r.Group("/v1", authRequired())
	{
		v1.GET("/posts", listPosts)
		v1.POST("/posts/:id/comments", comment)
		admin := v1.Group("/admin")
		admin.Use(adminOnly())
		admin.DELETE("/posts/*path", removePost)
	}
	r.Use(lateMiddleware())
	r.GET("/late", ping)
	r.Static("/assets", "./public")
	_ = r.Run(":8082")
}

func authRequired() gin.HandlerFunc   { return func(c *gin.Context) {} }
func adminOnly() gin.HandlerFunc      { return func(c *gin.Context) {} }
func lateMiddleware() gin.HandlerFunc { return func(c *gin.Context) {} }
func ping(c *gin.Context)             {}
func listPosts(c *gin.Context)        {}
func comment(c *gin.Context)          {}
func removePost(c *gin.Context)       {}
